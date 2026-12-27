"""No model at all (``provider: none``): it proposes nothing, so every check comes from the team-authored
rules in ``knowledge.yaml``. No key, no network and no recording. The UI and the audit log name it, so a
rules-only run is never shown as an AI run."""

from __future__ import annotations

from typing import Any


class RulesOnly:
    name = "rules (no AI)"
    mode = "rules"

    def complete_json(self, task: str, system: str, payload: dict[str, Any],
                      schema: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"invariants": []}

    def provenance(self, task: str) -> dict[str, str]:
        return {"source": "team-authored rules in knowledge.yaml", "model": "none", "prompt_version": "none"}
