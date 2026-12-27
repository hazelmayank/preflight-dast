"""LLM client interface and provider config."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Protocol

import yaml

LLM_CONFIG = Path(__file__).with_name("llm.yaml")
PROVIDER_ENV = "PREFLIGHT_LLM_PROVIDER"  # chooses the provider for one run without editing llm.yaml


class LLMError(RuntimeError):
    pass


class LLMClient(Protocol):
    name: str
    mode: str  # "live", "replay" or "rules": where proposals really come from, shown wherever they are

    def complete_json(self, task: str, system: str, payload: dict[str, Any], schema: dict[str, Any],
                      ) -> dict[str, Any]:
        """Return a JSON object. A live model is held to the JSON ``schema``; the caller still validates."""
        ...


def load_llm_config(path: Path | str = LLM_CONFIG) -> dict[str, Any]:
    conf = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return {**conf, "provider": os.environ.get(PROVIDER_ENV) or conf["provider"]}
