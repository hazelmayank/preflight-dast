"""Label every API route from documentation, deployment and traffic evidence.

* documented_active: documented, with traffic in the observation window.
* shadow: deployed or observed, but missing from the documentation.
* zombie: documented and deployed, with no traffic in a window whose telemetry is complete.
* candidate_zombie: documented, quiet in the window, but the evidence falls short of a zombie: the
  telemetry is only partial, or no route registry confirms the route is still deployed.
* unknown: documented and quiet, but the telemetry is too thin to tell, or the registry says the route
  is not deployed (the documentation may be stale).

A route is never called a zombie just because the scanner saw no traffic: the logs have to be complete
for the whole window. Activity is reported on its own as active, inactive or unknown.
"""

from __future__ import annotations

from dataclasses import dataclass, field

LABELS = ("documented_active", "shadow", "zombie", "candidate_zombie", "unknown")


@dataclass(frozen=True)
class Label:
    endpoint: str
    label: str  # one of LABELS
    reason: str
    activity: str = "unknown"  # active | inactive | unknown
    documented: bool = False
    deployment: str = "unknown"  # deployed | not_in_registry | unknown
    hits_window: int = 0
    hits_total: int = 0
    last_request: str = ""
    sources: tuple[str, ...] = field(default_factory=tuple)
    change: str = "baseline"  # baseline | new | changed | unchanged
    change_reason: str = ""
    previous: dict | None = None  # this route in the last deploy's inventory, if it was there


def activity(hits_window: int, telemetry_status: str) -> str:
    if hits_window:
        return "active"
    return "inactive" if telemetry_status == "complete" else "unknown"


def decide(documented: bool, deployment: str, hits_window: int, telemetry_status: str,
           window_days: int, doc_name: str) -> tuple[str, str]:
    """(label, reason) for one route. Pure: every input is in the inventory entry next to the result."""
    traffic = f"{hits_window} requests in the last {window_days} days"
    if not documented:
        where = "deployed" if deployment == "deployed" else "observed"
        return "shadow", f"{where} but not in the documentation ({doc_name}); {traffic}"
    if hits_window:
        return "documented_active", traffic
    quiet = f"documented, no requests in the last {window_days} days"
    if deployment == "not_in_registry":
        return "unknown", f"{quiet}, and the route registry does not list it: the documentation may be stale"
    if telemetry_status == "insufficient":
        return "unknown", f"{quiet}, but the telemetry is insufficient to tell unused from unlogged"
    if telemetry_status == "partial":
        return "candidate_zombie", f"{quiet}; the telemetry is partial, so this is not yet proven"
    if deployment == "unknown":
        return "candidate_zombie", (f"{quiet}; complete telemetry, but no route registry confirms it is "
                                    "deployed")
    return "zombie", f"{quiet}; deployed and the telemetry for the window is complete"
