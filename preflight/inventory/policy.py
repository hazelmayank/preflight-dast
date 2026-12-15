"""Strict loader for ``inventory.yaml``: observation window, telemetry thresholds, non-API routes.

Every key is typed and unknown keys are refused, so a typo cannot quietly loosen the zombie rule.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from preflight.safety.files import read_file

POLICY_PATH = Path(__file__).with_name("inventory.yaml")


class InventoryPolicyError(ValueError):
    """inventory.yaml is missing, malformed or out of bounds."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Observation(_Strict):
    window_days: int = Field(ge=7, le=365)


class TelemetryRules(_Strict):
    require_declared_export: bool
    complete_day_coverage: float = Field(gt=0, le=1)
    partial_day_coverage: float = Field(ge=0, le=1)
    max_gap_days: int = Field(ge=0, le=30)
    min_sampling_rate: float = Field(gt=0, le=1)
    max_malformed_ratio: float = Field(ge=0, le=0.5)

    @model_validator(mode="after")
    def _ordered(self) -> TelemetryRules:
        if self.partial_day_coverage > self.complete_day_coverage:
            raise ValueError("partial_day_coverage must not be above complete_day_coverage")
        return self


class NonApi(_Strict):
    pattern: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=120)

    @field_validator("pattern")
    @classmethod
    def _regex(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"bad regex {v!r}: {exc}") from exc
        return v


Reported = Literal["shadow", "zombie", "candidate_zombie"]


class When(_Strict):
    labels: tuple[Reported, ...] = Field(min_length=1)
    anonymous_access: bool | None = None  # None: not a condition
    sensitive: bool | None = None

    def matches(self, label: str, anonymous_access: bool | None, sensitive: bool | None) -> bool:
        return (label in self.labels
                and (self.anonymous_access is None or anonymous_access is self.anonymous_access)
                and (self.sensitive is None or sensitive is self.sensitive))


class Recommendation(_Strict):
    when: When
    action: Literal["decommission", "restrict", "update"]
    urgency: Literal["high", "medium", "low"]
    why: str = Field(min_length=1, max_length=200)


class InventoryPolicy(_Strict):
    observation: Observation
    telemetry: TelemetryRules
    non_api: tuple[NonApi, ...] = ()
    report_labels: tuple[Reported, ...] = ()
    recommendations: tuple[Recommendation, ...] = ()

    @model_validator(mode="after")
    def _every_label_has_a_fallback(self) -> InventoryPolicy:
        fallback = {lab for r in self.recommendations
                    if r.when.anonymous_access is None and r.when.sensitive is None for lab in r.when.labels}
        missing = set(self.report_labels) - fallback
        if missing:
            raise ValueError(f"no unconditional recommendation for {sorted(missing)}")
        return self

    def recommend(self, label: str, anonymous_access: bool | None, sensitive: bool | None) -> Recommendation:
        return next(r for r in self.recommendations if r.when.matches(label, anonymous_access, sensitive))

    def non_api_reason(self, path: str) -> str | None:
        for rule in self.non_api:
            if re.search(rule.pattern, path):
                return rule.reason
        return None


def load_policy(path: Path | str = POLICY_PATH) -> InventoryPolicy:
    try:
        raw = yaml.safe_load(read_file(Path(path)))
        return InventoryPolicy.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise InventoryPolicyError(f"inventory policy {Path(path).name}: {exc}") from exc
