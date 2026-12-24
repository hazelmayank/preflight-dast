"""Retest: re-run a ticket's stored reproduction after a fix deploy and update its status.

A ticket that proves several variations is resolved only when every one of them holds again. The variations it
did not prove are covered by the regression sweep, which runs the whole invariant.
"""

from __future__ import annotations

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.checks import REGISTRY
from preflight.execution.client import Inconclusive
from preflight.execution.oracle import CheckContext, CheckResult, Trial

from .tickets import TicketStore


def retest_ticket(ctx: CheckContext, store: TicketStore, ticket_id: str, version: str) -> str:
    """Return "resolved", "reopened" or "inconclusive" and record it in the ticket history."""
    ticket = store.get(ticket_id)
    plan = CheckPlan.model_validate(ticket["plan"])
    unclear: list[str] = []
    violated: list[str] = []
    variations = ticket.get("variations") or [None]
    for name in variations:
        prefix = f"{name}: " if name else ""
        try:
            res = _rerun(ctx, plan, name)
        except Inconclusive as exc:
            unclear.append(f"{prefix}{exc}")
            continue
        if res.control_ok is False:
            unclear.append(f"{prefix}the normal flow failed, so the control did not pass")
        elif res.violated:
            violated.append(name or "")
    which = f" ({', '.join(violated)})" if any(violated) else ""
    if violated:
        store.add_history(ticket_id, "reopened", f"still violated on {version}{which}", status="Reopened")
        return "reopened"
    if unclear:
        store.add_history(ticket_id, "retest inconclusive", f"{version}: {'; '.join(unclear)}")
        return "inconclusive"
    held = f" ({', '.join(variations)})" if variations != [None] else ""
    store.add_history(ticket_id, "resolved",
                      f"invariant holds on {version}{held}; normal flow still passes", status="Resolved")
    return "resolved"


def _rerun(ctx: CheckContext, plan: CheckPlan, variation: str | None) -> CheckResult:
    if variation:
        ctx.trial = Trial(1, variation)
    return REGISTRY[plan.check](ctx, plan, True)
