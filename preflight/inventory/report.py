"""Risk report for every shadow and zombie endpoint: evidence, owner and a recommendation.

Each fact carries where it came from:

* ``confirmed``: observed directly (a log row, an anonymous probe, an OPTIONS answer, a response body,
  the route registry);
* ``inferred``: derived from other evidence (an owner from a path rule, auth from a header in a recorded
  journey);
* ``unknown``: not tested. Unknown is never reported as safe.

A zombie is re-checked here against the inventory's own evidence. If the telemetry was not complete or
the deployment not confirmed, it is reported as a candidate and the report says why, whatever the input
file claimed.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from preflight.safety.files import read_file
from preflight.triage.triage import owner_for

from .policy import InventoryPolicy

SENSITIVE_CFG = Path(__file__).resolve().parent.parent / "execution" / "sensitive_fields.yaml"
SCHEMA = "preflight.inventory_report/1"


def _sensitive_patterns() -> list[re.Pattern[str]]:
    cfg = yaml.safe_load(read_file(SENSITIVE_CFG))
    names = list(cfg.get("always_sensitive", [])) + list(cfg.get("masked_when_present", []))
    return [re.compile(f"^(?:{p})$", re.IGNORECASE) for p in names]


def zombie_evidence(route: dict[str, Any], telemetry: dict[str, Any]) -> list[str]:
    """What is missing for a zombie label; empty when the evidence is sufficient."""
    missing = []
    if telemetry.get("status") != "complete":
        missing.append(f"telemetry is {telemetry.get('status', 'unknown')}, not complete")
    if route.get("deployment") != "deployed":
        missing.append(f"deployment is {route.get('deployment', 'unknown')}, not confirmed by a registry")
    if route.get("hits_window"):
        missing.append(f"{route['hits_window']} requests in the window")
    if not route.get("documented"):
        missing.append("not documented")
    return missing


def _reachability(route: dict[str, Any], node: dict[str, Any] | None, version: str) -> dict[str, Any]:
    node = node or {}
    basis = node.get("auth_basis")
    auth_evidence = {"anonymous_probe": "confirmed", "har": "inferred"}.get(basis or "", "unknown")
    return {
        "deployed": route.get("deployment"),
        "deployed_evidence": "confirmed" if route.get("deployment") in ("deployed", "not_in_registry")
        else "unknown",
        "responds": node.get("exists"),
        "allowed_methods": node.get("allowed_methods"),
        "responds_evidence": "confirmed" if node.get("exists") is not None else "unknown",
        "needs_auth": node.get("needs_auth"),
        "anonymous_access": node.get("anonymous_access"),
        "anonymous_status": node.get("anonymous_status"),
        "roles_allowed": node.get("roles_allowed", []),
        "roles_denied": node.get("roles_denied", []),
        "auth_basis": basis,
        "auth_evidence": auth_evidence,
        # the deploy the active evidence (OPTIONS, anonymous probe) was collected on; None if there is none
        "probed_in": node.get("active_evidence_from")
        or (version if basis == "anonymous_probe" or node.get("exists") is not None else None),
    }


def _sensitive(node: dict[str, Any] | None, patterns: list[re.Pattern[str]]) -> dict[str, Any]:
    node = node or {}
    anon = node.get("anonymous_fields")  # None: no anonymous probe answered
    seen = sorted(set(node.get("response_fields") or []) | set(anon or []))
    observed = bool(seen) or anon is not None
    hits = sorted(f for f in seen if any(p.match(f) for p in patterns))
    anon_hits = sorted(f for f in anon or [] if any(p.match(f) for p in patterns))
    return {
        "fields": hits,
        "exposed": bool(hits) if observed else None,  # None: no response was ever seen
        "evidence": "confirmed" if observed else "unknown",
        "returned_to_anonymous_caller": anon_hits if anon is not None else None,
        "anonymous_evidence": "confirmed" if anon is not None else "unknown",
    }


def _comparison(route: dict[str, Any], inv: dict[str, Any]) -> dict[str, Any]:
    prev = route.get("previous")
    return {
        "current_version": inv.get("version"),
        "previous_version": (inv.get("changes") or {}).get("previous_version"),
        "change": route.get("change"),
        "change_reason": route.get("change_reason") or None,
        "previous_label": prev.get("label") if prev else None,
        "previous_hits_window": prev.get("hits_window") if prev else None,
        "previous_deployment": prev.get("deployment") if prev else None,
        "label_changed": bool(prev) and prev.get("label") != route.get("label"),
    }


def build_report(inventory: dict[str, Any], policy: InventoryPolicy,
                 graph_nodes: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """One entry per shadow / zombie / candidate-zombie route of ``inventory`` (its ``to_dict()``)."""
    telemetry = inventory.get("telemetry") or {}
    patterns = _sensitive_patterns()
    version = inventory.get("version") or ""
    entries = []
    for route in inventory.get("routes", []):
        label, notes = route.get("label"), []
        if label == "zombie":
            missing = zombie_evidence(route, telemetry)
            if missing:
                label = "candidate_zombie"
                notes.append("not reported as a zombie: " + "; ".join(missing))
        if label not in policy.report_labels:
            continue
        node = (graph_nodes or {}).get(f"endpoint:{route['endpoint']}")
        reach = _reachability(route, node, version)
        sens = _sensitive(node, patterns)
        # True if any sensitive field was seen; False only if responses were seen and none was; else None
        exposed = True if sens["exposed"] or sens["returned_to_anonymous_caller"] else sens["exposed"]
        rec = policy.recommend(label, reach["anonymous_access"], exposed)
        owner = owner_for(route["endpoint"].split(" ", 1)[1])
        entries.append({
            "endpoint": route["endpoint"],
            "label": label,
            "label_reason": route.get("reason"),
            "notes": notes,
            "last_seen": {"last_request": route.get("last_request") or None,
                          "hits_window": route.get("hits_window", 0),
                          "hits_total": route.get("hits_total", 0),
                          "evidence": "confirmed" if route.get("last_request") else "unknown",
                          "source": "access logs"},
            "observation_window": {"start": telemetry.get("window_start") or None,
                                   "end": telemetry.get("window_end") or None,
                                   "days": telemetry.get("window_days")},
            "logging_completeness": {k: telemetry.get(k) for k in (
                "status", "declared_export", "day_coverage", "days_with_rows", "max_gap_days",
                "sampling_rate", "malformed", "problems")},
            "reachability": reach,
            "sensitive_data": sens,
            "versions": _comparison(route, inventory),
            "owner": {**owner, "evidence": "inferred", "basis": "path rule in triage/ownership.yaml"},
            "recommendation": {"action": rec.action, "urgency": rec.urgency, "why": rec.why},
        })
    order = {"high": 0, "medium": 1, "low": 2}
    entries.sort(key=lambda e: (order[e["recommendation"]["urgency"]], e["endpoint"]))
    actions: dict[str, int] = {}
    for e in entries:
        actions[e["recommendation"]["action"]] = actions.get(e["recommendation"]["action"], 0) + 1
    return {"schema": SCHEMA, "version": version, "inventory_policy_sha256": inventory.get("policy_sha256"),
            "telemetry_status": telemetry.get("status"), "documentation": inventory.get("documentation"),
            "graph_used": graph_nodes is not None, "actions": actions, "endpoints": entries}


def _fmt(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list | tuple):
        return ", ".join(str(v) for v in value) or "none"
    return str(value)


def to_markdown(report: dict[str, Any]) -> str:
    lines = [f"# API inventory report: {report['version']}", "",
             f"Telemetry: {report['telemetry_status']}. Documentation: "
             f"{(report.get('documentation') or {}).get('source', 'unknown')}. "
             "Facts are marked confirmed (observed), inferred (derived) or unknown (not tested).", "",
             "| Endpoint | Label | Action | Urgency | Owner |", "|---|---|---|---|---|"]
    for e in report["endpoints"]:
        lines.append(f"| `{e['endpoint']}` | {e['label']} | {e['recommendation']['action']} | "
                     f"{e['recommendation']['urgency']} | {e['owner']['team']} |")
    for e in report["endpoints"]:
        r, s, w, c, v = (e["reachability"], e["sensitive_data"], e["observation_window"],
                         e["logging_completeness"], e["versions"])
        lines += [
            "", f"## `{e['endpoint']}`: {e['label']}", "", e["label_reason"] or "",
            *[f"- Note: {n}" for n in e["notes"]],
            f"- Last seen: {_fmt(e['last_seen']['last_request'])} ({e['last_seen']['hits_window']} requests "
            f"in the window, {e['last_seen']['hits_total']} in all logs; {e['last_seen']['evidence']})",
            f"- Observation window: {_fmt(w['start'])} to {_fmt(w['end'])} ({_fmt(w['days'])} days)",
            f"- Logging completeness: {_fmt(c['status'])}, day coverage {_fmt(c['day_coverage'])}, "
            f"longest gap {_fmt(c['max_gap_days'])} days, sampling {_fmt(c['sampling_rate'])}, "
            f"declared export {_fmt(c['declared_export'])}",
            f"- Reachability: deployment {_fmt(r['deployed'])} ({r['deployed_evidence']}); responds "
            f"{_fmt(r['responds'])} ({r['responds_evidence']}); methods {_fmt(r['allowed_methods'])}"
            + (f"; probes from {r['probed_in']}" if r["probed_in"] else ""),
            f"- Authentication: needs a login {_fmt(r['needs_auth'])}, anonymous access "
            f"{_fmt(r['anonymous_access'])} (HTTP {_fmt(r['anonymous_status'])}; {r['auth_evidence']})",
            f"- Sensitive data: {_fmt(s['fields'])} ({s['evidence']}); to an anonymous caller: "
            f"{_fmt(s['returned_to_anonymous_caller'])} ({s['anonymous_evidence']})",
            f"- Versions: {_fmt(v['previous_version'])} -> {_fmt(v['current_version'])}, change "
            f"{_fmt(v['change'])}, previous label {_fmt(v['previous_label'])}",
            f"- Owner: {e['owner']['team']} ({e['owner']['contact']}; {e['owner']['evidence']})",
            f"- Recommendation: **{e['recommendation']['action']}** ({e['recommendation']['urgency']}): "
            f"{e['recommendation']['why']}",
        ]
    return "\n".join(lines) + "\n"
