"""The verifier: the only place a finding is declared.

A finding needs (1) the variation to violate the invariant in a first trial, (2) the normal flow in
that trial to have behaved correctly (the negative control), and (3) a second, independent trial to
violate it again. Anything else is "clean" or "inconclusive"; nothing unproven is reported.

Some kinds have several variations (``VARIATIONS``). Each one is proven on its own by those rules, so two
different variations never count as a reproduction of each other. One finding then lists every proven
variation, and the verdict is clean only if all of them ran and held.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any

from preflight.discovery.invariant_schema import VARIATIONS, CheckPlan

from .checks import REGISTRY
from .client import Exchange, Inconclusive
from .oracle import CheckContext, CheckResult, Trial

REPRODUCTIONS = 2


@dataclass
class Finding:
    invariant_id: str
    kind: str
    method: str
    endpoint: str
    proof: list[dict[str, Any]]
    control: list[dict[str, Any]]
    reproduced: int
    impact: dict[str, Any]
    curl: str
    detected_at: float = field(default_factory=time.time)
    variations: list[str] = field(default_factory=list)  # the proven ones; empty for a single-variation kind
    coverage: dict[str, str] = field(default_factory=dict)  # every variation and how it ended
    simulated: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class Verdict:
    invariant_id: str
    status: str  # finding | clean | inconclusive
    reason: str
    finding: Finding | None = None
    trials: int = 0
    variations: dict[str, str] = field(default_factory=dict)  # variation -> status


def _labelled(ex: Exchange, variation: str | None, trial: int) -> dict[str, Any]:
    ev = ex.evidence()
    if variation:
        ev["label"] = f"[{variation}, trial {trial}] {ev['label']}"
    return ev


def curl_repro(ex_evidence: dict[str, Any]) -> str:
    """A curl command for the variation request (token placeholder; secrets are never stored)."""
    parts = [f"curl -s -X {ex_evidence['method']} '{ex_evidence['url']}'"]
    auth = ex_evidence.get("auth")
    if auth == "cookie":
        parts.append("-H 'Cookie: $COPIED_SESSION_COOKIE'")
    elif auth == "bearer" or (not auth and ex_evidence["actor"]
                              and "without credentials" not in ex_evidence["label"]):
        parts.append("-H 'Authorization: Bearer $TOKEN'")
    if ex_evidence["request_body"] is not None:
        import json
        parts += ["-H 'Content-Type: application/json'",
                  f"-d '{json.dumps(ex_evidence['request_body'])}'"]
    return " ".join(parts)


def verify(ctx: CheckContext, plan: CheckPlan) -> Verdict:
    names = VARIATIONS.get(plan.check)
    if not names:
        return _verify_one(ctx, plan)
    each = {n: _verify_one(ctx, plan, n) for n in names}
    ended = {n: v.status for n, v in each.items()}
    reason = "; ".join(f"{n}: {v.status} ({v.reason})" for n, v in each.items())
    trials = sum(v.trials for v in each.values())
    proven = [v.finding for v in each.values() if v.finding]
    if proven:
        return Verdict(plan.invariant_id, "finding", reason, _merge(proven, ended), trials, ended)
    status = "inconclusive" if "inconclusive" in ended.values() else "clean"
    return Verdict(plan.invariant_id, status, reason, None, trials, ended)


def _merge(found: list[Finding], ended: dict[str, str]) -> Finding:
    """One finding per invariant, led by a proven takeover if there is one, with all the evidence."""
    lead = next((f for f in found if f.impact.get("account_takeover")), found[0])
    impact: dict[str, Any] = {}
    for f in found:
        impact |= {k: v for k, v in f.impact.items() if v or k not in impact}
    return replace(lead, impact=impact, coverage=ended,
                   proof=[e for f in found for e in f.proof], control=[e for f in found for e in f.control],
                   variations=[v for f in found for v in f.variations],
                   simulated=list(dict.fromkeys(s for f in found for s in f.simulated)))


def _trial(ctx: CheckContext, plan: CheckPlan, number: int, variation: str | None) -> CheckResult:
    if variation is not None:
        ctx.trial = Trial(number, variation)
    return REGISTRY[plan.check](ctx, plan, number == 1)


def _verify_one(ctx: CheckContext, plan: CheckPlan, variation: str | None = None) -> Verdict:
    try:
        first = _trial(ctx, plan, 1, variation)
        if first.control_ok is False:
            return Verdict(plan.invariant_id, "inconclusive",
                           "the normal flow did not behave correctly, so the control failed", trials=1)
        if not first.violated:
            return Verdict(plan.invariant_id, "clean", "the invariant held", trials=1)
        again = _trial(ctx, plan, 2, variation)
    except Inconclusive as exc:
        return Verdict(plan.invariant_id, "inconclusive", str(exc))
    if not again.violated:
        return Verdict(plan.invariant_id, "inconclusive",
                       "violated once but did not reproduce on the second trial", trials=2)
    # A single request proves the one-step kinds. An identity variation needs its whole chain as evidence.
    proofs = [r.proof if variation else r.proof[-1:] for r in (first, again)]
    impact = first.impact | ({"account_takeover": first.takeover and again.takeover} if variation else {})
    finding = Finding(
        plan.invariant_id, plan.check, plan.method, plan.endpoint,
        proof=[_labelled(e, variation, n) for n, p in enumerate(proofs, 1) for e in p],
        control=[_labelled(e, variation, 1) for e in first.control], reproduced=REPRODUCTIONS,
        impact=impact, curl=curl_repro((first.key or first.proof[-1]).evidence()),
        variations=[variation] if variation else [], simulated=[first.simulated] if first.simulated else [])
    return Verdict(plan.invariant_id, "finding", "violated twice; control passed", finding, 2)
