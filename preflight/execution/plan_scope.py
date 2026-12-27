"""What one check plan asks a person to approve at once: its plan approval request.

Everything comes from trusted sources: the check registry (which check, its variations, how often it replays
the journey and sends the step under test, which other routes it calls), the recorded journeys (which earlier
steps the step under test needs), the test-account config (which personas) and the gateway's reserved-action
policy (which of those requests are reserved). Nothing comes from the LLM or from target responses: the plan
only names the check kind, method and endpoint of an invariant a person confirmed.

The gateway re-derives the rule of every endpoint, caps the budget and the lifetime, and decides per request
whether the approval covers it. Anything outside it is still held for a single-request approval.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterator
from typing import Any

from preflight.discovery.invariant_schema import CATALOGUE, CheckPlan, base_id

from .checks import ROLE_RANK
from .client import Inconclusive
from .identity_checks import reads_as, route
from .oracle import Account, CheckContext
from .registry import CheckSpec, Send, check_for
from .surface_checks import WEBHOOK_ACTOR


def _names(accounts: list[Account], keep) -> set[str]:
    return {a.name for a in accounts if keep(a)}


def _target_personas(ctx: CheckContext, plan: CheckPlan, session: str | None) -> set[str]:
    """Who sends the request to the endpoint under test, per check kind (see ``checks.py``)."""
    accts = ctx.accounts
    if plan.check == "role_boundary":
        allowed = [str(r) for r in (plan.params.get("allowed_roles") or ["admin"])]
        admin = next((a for a in accts if a.role == allowed[0]), None)
        if admin is None:
            return set()
        return {admin.name} | _names(accts, lambda a: a.role not in allowed and a.tenant == admin.tenant)
    if plan.check == "tenant_isolation_read":
        tenants = list(dict.fromkeys(a.tenant for a in accts))[:2]
        return _names(accts, lambda a: a.tenant in tenants and a.role in ("admin", "agent"))
    if plan.check == "no_sensitive_exposure":
        tenant = accts[0].tenant if accts else ""
        return _names(accts, lambda a: a.tenant == tenant and a.role in ("admin", "agent"))
    if plan.check == "mass_assignment":  # the lowest role edits itself; the top role of its tenant restores
        ranked = sorted({a.role for a in accts}, key=lambda r: ROLE_RANK.get(r, 1))
        low = next((a for a in accts if a.role == ranked[0]), None) if ranked else None
        if low is None:
            return set()
        return {low.name} | _names(accts, lambda a: a.role == ranked[-1] and a.tenant == low.tenant)
    if plan.check == "unsigned_webhook":  # the forged callback carries no session
        return {WEBHOOK_ACTOR}
    out = {session} if session else set()
    if plan.check == "ownership_modify":  # the variation: an agent of another agency sends the same change
        owner = next((a for a in accts if a.email == session), None)
        out |= _names(accts, lambda a: a.role == "agent" and a.email != session
                      and (owner is None or a.tenant != owner.tenant))
    return out


def _budget(spec: CheckSpec, plan: CheckPlan, setup: int, target: int, trials: int) -> int:
    """Reserved requests one run may send: ``setup`` reserved journey steps per replay, ``target`` (0 or 1)
    per send to the endpoint under test. valid_transitions rebuilds the flow once for the control and once per
    prerequisite it leaves out, and a replay that leaves a reserved step out sends one fewer."""
    if plan.check == "valid_transitions":
        n = max(1, len(plan.params.get("related_endpoints") or []))
        skips = n * (max(setup - 1, 0) + target)
        return sum((setup + target if t == 0 else 0) + skips for t in range(trials))
    return sum(spec.replays[t] * setup + spec.target_sends[t] * target for t in range(trials))


def _route(ctx: CheckContext, plan: CheckPlan, s: Send) -> tuple[str, str] | None:
    """The mapped route of one of a check's own requests, or None when the app has none."""
    method = s.method or plan.method
    if s.when and not re.search(s.when, reads_as(ctx, plan.method, plan.endpoint)):
        return None
    if not s.path:
        return method, plan.endpoint
    try:
        return method, route(ctx, method, s.path.replace("{target}", re.escape(plan.endpoint)))
    except Inconclusive:
        return None


def _senders(ctx: CheckContext, who: str, trials: int) -> set[str]:
    if who in ("agent", "admin"):
        found = next((a for a in ctx.accounts if a.role == who), ctx.accounts[0] if ctx.accounts else None)
        return {found.name} if found else set()
    if who == "lockout":
        return set(ctx.personas.upcoming("lockout", trials))
    attacker = {ctx.personas.attacker.name} if ctx.personas.attacker else set()
    return attacker | set(ctx.personas.upcoming("general", trials))


def _own_requests(ctx: CheckContext, plan: CheckPlan, spec: CheckSpec, trials: int
                  ) -> tuple[list[dict[str, Any]], set[str], int]:
    """The held requests a check makes outside any journey: their routes, who sends them and how many."""
    routes: dict[tuple[str, str], None] = {}
    senders: set[str] = set()
    most = 0
    for s in spec.sends:
        where = _route(ctx, plan, s)
        if where and ctx.client.gw.reserved.match(*where):
            routes[where] = None
            senders |= _senders(ctx, s.who, trials)
            most += s.most * trials
    return [{"method": m, "template": t, "example_body": None} for m, t in routes], senders, most


def plan_request(ctx: CheckContext, plan: CheckPlan, trials: int) -> dict[str, Any] | None:
    """The binding to ask for when ``plan`` runs ``trials`` trials (2 for a verification, 1 for a retest),
    or None when none of its requests is reserved."""
    spec: CheckSpec = check_for(plan.check)
    reserved = ctx.client.gw.reserved.match
    endpoints: list[dict[str, Any]] = []
    personas: set[str] = set()
    setup, session, example = 0, None, None
    if any(spec.replays) and ctx.flow is not None:
        try:
            last = ("POST", route(ctx, "POST", spec.setup)) if spec.setup else (plan.method, plan.endpoint)
            idx = ctx.flow.find(*last)
        except Inconclusive:
            idx = None
        if idx is not None:
            target = ctx.flow.steps[idx]
            session, example = target.session, target.body
            for i in ctx.flow.closure(idx):
                s = ctx.flow.steps[i]
                if (i != idx or spec.setup) and reserved(s.method, s.template):
                    endpoints.append({"method": s.method, "template": s.template, "example_body": s.body})
                    personas.add(s.session or "")
                    setup += 1
    own, senders, most = _own_requests(ctx, plan, spec, trials)
    endpoints += own
    personas |= senders
    target_reserved = not spec.sends and reserved(plan.method, plan.endpoint) is not None
    if target_reserved:
        endpoints.append({"method": plan.method, "template": plan.endpoint, "example_body": example})
        personas |= _target_personas(ctx, plan, session)
    if not endpoints:
        return None
    budget = _budget(spec, plan, setup, int(target_reserved), trials) + most
    return {"version": ctx.version, "check": f"{spec.id} {spec.kind}",
            "label": CATALOGUE.get(base_id(plan.invariant_id), ("", plan.invariant_id))[1],
            "endpoints": endpoints, "personas": sorted(personas - {""}), "budget": budget,
            "variations": [f"{k}: {v}" for k, v in spec.variations.items()]}


@contextlib.contextmanager
def plan_approval(ctx: CheckContext | None, plan: CheckPlan, trials: int) -> Iterator[str | None]:
    """Run the body as ``plan``: every request is tagged with the plan id, and, when the client asks for plan
    approvals, a person approves the plan's reserved requests once before any is sent."""
    if ctx is None:  # nothing can be sent without a context
        yield None
        return
    request = plan_request(ctx, plan, trials) if getattr(ctx.client, "plan_approvals", False) else None
    label = f"{plan.invariant_id} ({request['check']})" if request else plan.invariant_id
    with ctx.client.under_plan(plan.invariant_id, request, label) as approval:
        yield approval
