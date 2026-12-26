"""One check plan per confirmed invariant, built by code from exactly what the person confirmed.

No model is asked here. The LLM (or a knowledge.yaml rule) proposes an invariant with its endpoint and
parameters, a person confirms that proposal, and the plan is a copy of it. So nothing can change between the
confirmation and the check, and planning works the same with a live model, a replay or no model at all.
No confirmed invariant, no plan.
"""

from __future__ import annotations

from preflight.discovery.invariant_schema import CheckPlan, InvariantCandidate


def plan_checks(confirmed: list[InvariantCandidate]) -> list[CheckPlan]:
    return [CheckPlan(invariant_id=c.id, check=c.kind, method=c.method, endpoint=c.endpoint,
                      params=c.params, rationale=(c.evidence or [c.statement])[0][:300]) for c in confirmed]
