"""Build the auditable API inventory for one deployment, and what changed since the last one.

Sources, all optional except the API map:

====================  ===========================================  =====================
route registry        the router dump the deploy publishes         deployed or not
access logs           JSONL rows, plus an export manifest          traffic, completeness
HAR, bundle, logs     the API map recon built                      observed
OpenAPI               the published documentation                  documented
source snapshot       the deployed application's code (``ast``)    changed handlers
====================  ===========================================  =====================

The inventory records the hash of every input and of the policy, the telemetry assessment, and per
route the evidence and the reason for its label, so a reader can check each decision.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from preflight.recon.api_map import ApiMap
from preflight.recon.route_diff import SourceRoutes, diff_handlers, diff_keys, routes_from_path
from preflight.recon.router_dump import RouterDumpError, load_router_dump

from .classifier import LABELS, Label, activity, decide
from .docs import Documentation, DocumentationError, client_surface, load_openapi
from .policy import POLICY_PATH, InventoryPolicy, load_policy
from .telemetry import Telemetry, assess

SCHEMA = "preflight.inventory/1"
HISTORY = 20


@dataclass
class InventoryInputs:
    amap: ApiMap
    logs: Path | None = None
    telemetry_manifest: Path | None = None
    openapi: Path | None = None
    routes: Path | None = None
    source_snapshot: Path | None = None


@dataclass
class Inventory:
    version: str
    labels: list[Label]
    excluded: list[dict[str, str]]
    telemetry: Telemetry
    documentation: Documentation
    deployment: dict[str, Any]
    changes: dict[str, Any]
    inputs: dict[str, Any]
    policy_sha256: str
    problems: list[str] = field(default_factory=list)
    signatures: dict[str, str] = field(default_factory=dict)
    handlers: dict[str, str] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(LABELS, 0)
        for lab in self.labels:
            out[lab.label] += 1
        return out

    def prioritised(self) -> set[str]:
        """Routes this deploy added or changed: checks on them run first."""
        return {lab.endpoint for lab in self.labels if lab.change in ("new", "changed")}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA, "version": self.version, "policy_sha256": self.policy_sha256,
            "inputs": self.inputs, "documentation": self.documentation.summary(),
            "deployment": self.deployment, "telemetry": self.telemetry.summary(), "counts": self.counts(),
            "changes": self.changes, "problems": self.problems,
            "routes": [{**asdict(lab), "sources": list(lab.sources)} for lab in self.labels],
            "excluded": self.excluded, "signatures": self.signatures, "handlers": self.handlers,
            "history": self.history,
        }


def _sha(path: Path | None) -> dict[str, str] | None:
    if path is None:
        return None
    try:
        return {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    except OSError as exc:
        return {"file": path.name, "error": type(exc).__name__}


def _signature(amap: ApiMap, key: str, router_name: str) -> str:
    ep = amap.endpoints.get(key)
    shape = {"query": sorted(ep.query_params) if ep else [], "body": sorted(ep.body_fields) if ep else [],
             "router_name": router_name}
    return hashlib.sha256(json.dumps(shape, sort_keys=True).encode()).hexdigest()[:16]


def load_previous(path: Path) -> dict[str, Any] | None:
    """The inventory of the last deploy, or None if there is none or it is not one of ours."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("routes"), list):
        return None
    return data


def build_inventory(inp: InventoryInputs, version: str = "", previous: dict[str, Any] | None = None,
                    policy: InventoryPolicy | None = None) -> Inventory:
    policy = policy or load_policy()
    problems: list[str] = []
    window = policy.observation.window_days

    docs: Documentation = client_surface(inp.amap)
    if inp.openapi is not None:
        try:
            docs = load_openapi(inp.openapi)
        except DocumentationError as exc:
            problems.append(f"OpenAPI not used, the client surface stands in: {exc}")

    registry: dict[str, str] | None = None
    deployment: dict[str, Any] = {"registry": None, "registry_version": None, "routes": None}
    if inp.routes is not None:
        try:
            dump_version, routes = load_router_dump(inp.routes)
            registry = {r.key: r.name for r in routes}
            deployment = {"registry": inp.routes.name, "registry_version": dump_version or None,
                          "routes": len(registry)}
            if dump_version and version and dump_version != version:
                problems.append(f"the route registry is for {dump_version}, the deploy is {version}")
        except RouterDumpError as exc:
            problems.append(f"route registry not used: {exc}")

    telemetry = assess(inp.logs, inp.telemetry_manifest, policy.telemetry, window)
    source = routes_from_path(inp.source_snapshot) if inp.source_snapshot else SourceRoutes()
    problems += source.problems

    keys = set(inp.amap.endpoints) | docs.keys | set(registry or ()) | set(telemetry.routes)
    labels: list[Label] = []
    excluded: list[dict[str, str]] = []
    signatures: dict[str, str] = {}
    for key in sorted(keys):
        path = key.split(" ", 1)[1]
        why = policy.non_api_reason(path)
        if why:
            excluded.append({"endpoint": key, "reason": why})
            continue
        traffic = telemetry.routes.get(key)
        hits = traffic.window_hits if traffic else 0
        dep = "unknown" if registry is None else ("deployed" if key in registry else "not_in_registry")
        documented = key in docs.keys
        label, reason = decide(documented, dep, hits, telemetry.status, window, docs.name)
        ep = inp.amap.endpoints.get(key)
        sources = set(ep.sources) if ep else set()
        sources |= {"openapi"} if docs.source == "openapi" and documented else set()
        sources |= {"router"} if dep == "deployed" else set()
        labels.append(Label(key, label, reason, activity(hits, telemetry.status), documented, dep, hits,
                            traffic.total_hits if traffic else 0, traffic.last_request if traffic else "",
                            tuple(sorted(sources))))
        signatures[key] = _signature(inp.amap, key, (registry or {}).get(key, ""))

    changes = _changes(previous, labels, signatures, source.handlers, registry)
    prev_routes = {r["endpoint"]: r for r in previous["routes"]
                   if isinstance(r, dict) and isinstance(r.get("endpoint"), str)} if previous else {}
    labels = [_with_change(lab, changes, prev_routes.get(lab.endpoint)) for lab in labels]
    inv = Inventory(
        version, labels, excluded, telemetry, docs, deployment, changes,
        inputs={"logs": _sha(inp.logs), "telemetry_manifest": _sha(inp.telemetry_manifest),
                "openapi": _sha(inp.openapi), "routes": _sha(inp.routes),
                "source_snapshot": {"path": inp.source_snapshot.name, "handlers": len(source.handlers)}
                if inp.source_snapshot else None},
        policy_sha256=hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest(), problems=problems,
        signatures=signatures, handlers=source.handlers)
    prev_history = previous.get("history", []) if previous else []
    inv.history = (prev_history + [{"version": version, "counts": inv.counts(),
                                    "telemetry": telemetry.status,
                                    "new": len(changes["new"]), "changed": len(changes["changed"]),
                                    "removed": len(changes["removed"])}])[-HISTORY:]
    return inv


def _changes(previous: dict[str, Any] | None, labels: list[Label], signatures: dict[str, str],
             handlers: dict[str, str], registry: dict[str, str] | None) -> dict[str, Any]:
    if previous is None:
        return {"previous_version": None, "new": [], "changed": {}, "removed": [], "handlers_changed": []}
    prev_routes = {r["endpoint"]: r for r in previous["routes"] if isinstance(r, dict) and "endpoint" in r}
    current = {lab.endpoint for lab in labels}
    keyed = diff_keys(set(prev_routes), current)
    removed = set(keyed.removed)
    if registry is not None:  # a route the last deploy had and this registry no longer lists
        removed |= {k for k, r in prev_routes.items()
                    if r.get("deployment") == "deployed" and k not in registry}
    changed: dict[str, str] = {}
    prev_sigs = previous.get("signatures") if isinstance(previous.get("signatures"), dict) else {}
    for key in (current & set(prev_routes)) - removed:  # a removed route is reported once, as removed
        if key in prev_sigs and prev_sigs[key] != signatures.get(key):
            changed[key] = "parameters or router name changed"
    prev_handlers = previous.get("handlers") if isinstance(previous.get("handlers"), dict) else {}
    code = diff_handlers(prev_handlers, handlers) if prev_handlers and handlers else None
    if code:
        for key in code.changed:
            if key in current and key not in removed:
                changed[key] = "handler code changed"
    return {"previous_version": previous.get("version"), "new": sorted(set(keyed.added) - removed),
            "changed": dict(sorted(changed.items())), "removed": sorted(removed),
            "handlers_changed": list(code.changed) if code else []}


_PREVIOUS_KEYS = ("label", "activity", "deployment", "documented", "hits_window", "last_request")


def _with_change(lab: Label, changes: dict[str, Any], prev: dict[str, Any] | None) -> Label:
    if changes["previous_version"] is None:
        return lab
    if prev is not None:
        lab = replace(lab, previous={"version": changes["previous_version"],
                                     **{k: prev.get(k) for k in _PREVIOUS_KEYS}})
    if lab.endpoint in changes["new"]:
        return replace(lab, change="new",
                       change_reason=f"not in the inventory of {changes['previous_version']}")
    if lab.endpoint in changes["changed"]:
        return replace(lab, change="changed", change_reason=changes["changed"][lab.endpoint])
    return replace(lab, change="unchanged")


def order_checks(plans: dict[str, Any], prioritised: set[str]) -> tuple[list[str], list[str]]:
    """Invariant ids: first those whose endpoint this deploy added or changed, then all the others."""
    first = sorted(i for i, p in plans.items() if f"{p.method} {p.endpoint}" in prioritised)
    return first, sorted(set(plans) - set(first))
