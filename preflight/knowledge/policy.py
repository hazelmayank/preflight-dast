"""Strict loader for ``knowledge.yaml``: workflows, invariant applicability and discovery budgets.

Every key is typed and unknown keys are refused, so a typo cannot quietly switch a rule off. Active
discovery may only use read-only methods, and its budgets have hard upper bounds here.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from preflight.discovery.invariant_schema import ALLOWED_PARAMS, CATALOGUE
from preflight.safety.files import read_file

POLICY_PATH = Path(__file__).with_name("knowledge.yaml")
READ_ONLY = {"GET", "HEAD", "OPTIONS"}
_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


class KnowledgePolicyError(ValueError):
    """knowledge.yaml is missing, malformed or asks for something not allowed."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"bad regex {value!r}: {exc}") from exc
    return value


class CrawlBudget(_Strict):
    max_requests_per_persona: int = Field(ge=1, le=50)
    max_ids_per_template: int = Field(ge=0, le=5)


class IntrospectionBudget(_Strict):
    max_requests: int = Field(ge=0, le=200)
    max_requests_new_reads: int = Field(default=0, ge=0, le=50)
    methods: tuple[str, ...]
    anonymous_get: bool

    @field_validator("methods")
    @classmethod
    def _read_only(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        bad = {m.upper() for m in v} - READ_ONLY
        if bad:
            raise ValueError(f"introspection may only use {sorted(READ_ONLY)}, not {sorted(bad)}")
        return tuple(m.upper() for m in v)


class Discovery(_Strict):
    crawl: CrawlBudget
    introspection: IntrospectionBudget
    active_on: Literal["first_deploy", "every_deploy", "never"]


class Step(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,40}$")
    method: str
    path: str
    # earlier steps of the same workflow whose STATE this step needs (pay before ticket). Team-authored,
    # so a valid_transitions check can leave each one out without guessing. Never a step that creates an
    # id this step uses: leaving that out is not a state skip.
    requires: tuple[str, ...] = ()

    @field_validator("method")
    @classmethod
    def _method(cls, v: str) -> str:
        if v.upper() not in _METHODS:
            raise ValueError(f"unknown method {v!r}")
        return v.upper()

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _regex(v)


class Workflow(_Strict):
    title: str = Field(min_length=1, max_length=120)
    steps: tuple[Step, ...] = Field(min_length=2)

    @model_validator(mode="after")
    def _unique(self) -> Workflow:
        names = [s.name for s in self.steps]
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate step names in {names}")
        for i, st in enumerate(self.steps):
            if bad := set(st.requires) - set(names[:i]):
                raise ValueError(f"step {st.name} requires {sorted(bad)}, which are not earlier steps")
        return self


class Selector(_Strict):
    steps: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    path: str | None = None
    path_param: bool | None = None
    response_fields_any: tuple[str, ...] = ()
    role_split: bool | None = None
    names_owner: bool | None = None  # its response says whose the record is (`owner_field` of the profile)
    newer_version: bool | None = None  # the map has a newer version of the endpoint (Issue 8)

    @field_validator("methods")
    @classmethod
    def _methods(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if bad := {m.upper() for m in v} - _METHODS:
            raise ValueError(f"unknown methods {sorted(bad)}")
        return tuple(m.upper() for m in v)

    @field_validator("path")
    @classmethod
    def _path(cls, v: str | None) -> str | None:
        return None if v is None else _regex(v)

    @model_validator(mode="after")
    def _not_empty(self) -> Selector:
        if not (self.steps or self.methods or self.path or self.path_param is not None
                or self.response_fields_any or self.role_split is not None
                or self.newer_version is not None or self.names_owner is not None):
            raise ValueError("an empty selector would match every endpoint")
        return self


class ParamRule(_Strict):
    """Check parameters the team wrote down for the endpoints whose path matches (never inferred)."""

    path: str
    allowed_roles: tuple[str, ...] = ()
    tenant_param: str | None = None
    related_paths: tuple[str, ...] = ()  # regexes, resolved against the inferred map

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _regex(v)

    @field_validator("related_paths")
    @classmethod
    def _related(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_regex(x) for x in v)

    @model_validator(mode="after")
    def _says_something(self) -> ParamRule:
        if not (self.allowed_roles or self.related_paths):
            raise ValueError("a parameter rule must name allowed_roles or related_paths")
        return self


class KnowledgePolicy(_Strict):
    discovery: Discovery
    workflows: dict[str, Workflow]
    applicability: dict[str, tuple[Selector, ...]]
    parameters: dict[str, tuple[ParamRule, ...]] = {}

    @model_validator(mode="after")
    def _references(self) -> KnowledgePolicy:
        for name in self.workflows:
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", name):
                raise ValueError(f"bad workflow name {name!r}")
        steps = {f"{w}.{s.name}" for w, wf in self.workflows.items() for s in wf.steps}
        for inv, selectors in self.applicability.items():
            if inv not in CATALOGUE:
                raise ValueError(f"{inv} is not in the invariant catalogue")
            for sel in selectors:
                if unknown := set(sel.steps) - steps:
                    raise ValueError(f"{inv} names unknown workflow steps {sorted(unknown)}")
        for inv, rules in self.parameters.items():
            if inv not in CATALOGUE:
                raise ValueError(f"{inv} is not in the invariant catalogue")
            allowed = ALLOWED_PARAMS[CATALOGUE[inv][0]]
            for r in rules:
                named = {"allowed_roles"} if r.allowed_roles else set()
                named |= {"tenant_param"} if r.tenant_param else set()
                named |= {"related_endpoints"} if r.related_paths else set()
                if extra := named - allowed:
                    raise ValueError(f"{inv} takes no parameter {sorted(extra)}")
        return self


def load_policy(path: Path | str = POLICY_PATH) -> KnowledgePolicy:
    try:
        raw = yaml.safe_load(read_file(Path(path)))
        return KnowledgePolicy.model_validate(raw)
    except (OSError, yaml.YAMLError, ValidationError, TypeError) as exc:
        raise KnowledgePolicyError(f"{Path(path).name} is invalid: {exc}") from exc
