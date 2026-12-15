"""Emit an inferred OpenAPI 3 document as a by-product of discovery. No spec is needed as input.

Every operation, parameter, body field and response says how it is known, in ``x-preflight-evidence``:

* ``confirmed``: observed in recorded traffic, the access logs, a probe response or the route registry;
* ``inferred``: derived, for example a call site in the front-end bundle, a parameter name recon chose,
  or a type guessed from one example value.

Types are always inferred. Parameter values, request bodies and response bodies are never copied in,
only names and guessed types. ``info.x-preflight`` states that the document is generated, not published.
"""

from __future__ import annotations

from typing import Any

from preflight.recon.api_map import ApiMap, path_params

from .classifier import Label

# Sources that mean the route was seen or declared, not only referenced by client code.
CONFIRMING = {"har": "recorded journey", "logs": "access logs", "router": "route registry",
              "crawl": "role crawl", "introspection": "probe", "openapi": "published documentation"}


def _type(value: Any) -> str:
    return {bool: "boolean", int: "integer", float: "number", str: "string"}.get(type(value), "string")


def _evidence(confirmed: bool, basis: str) -> dict[str, str]:
    return {"x-preflight-evidence": "confirmed" if confirmed else "inferred", "x-preflight-basis": basis}


def _operation(key: str, amap: ApiMap, lab: Label | None, node: dict[str, Any] | None) -> dict[str, Any]:
    method, path = key.split(" ", 1)
    ep = amap.endpoints.get(key)
    node = node or {}
    sources = set(ep.sources if ep else ()) | set(lab.sources if lab else ()) | set(node.get("sources", ()))
    seen = sorted(CONFIRMING[s] for s in sources if s in CONFIRMING)
    params: list[dict[str, Any]] = []
    for p in path_params(path):
        values = sorted(ep.examples.get(p, ())) if ep else []
        kind = "integer" if values and all(v.isdigit() for v in values) else "string"
        params.append({"name": p, "in": "path", "required": True, "schema": {"type": kind},
                       **_evidence(True, "path segment seen; name chosen by recon, type inferred"),
                       "x-preflight-name": "inferred"})
    for q, values in sorted((ep.query_params if ep else {}).items()):
        params.append({"name": q, "in": "query", "schema": {"type": _type(sorted(values)[0]) if values
                                                             else "string"},
                       **_evidence(bool(values), "seen with a value in a recorded journey" if values
                                   else "named in the front-end bundle only")})
    op: dict[str, Any] = {"parameters": params, "responses": {}}
    statuses = sorted(ep.statuses) if ep else []
    fields = node.get("response_fields") or sorted({f for fs in (ep.response_fields.values() if ep else ())
                                                    for f in fs})
    for s in statuses:
        resp: dict[str, Any] = {"description": "observed", **_evidence(True, "status seen in traffic")}
        if 200 <= s < 300 and fields:
            resp["content"] = {"application/json": {"schema": {
                "type": "object", "properties": {f: {} for f in fields},
                **_evidence(True, "field names seen in responses; types not inferred")}}}
        op["responses"][str(s)] = resp
    if not op["responses"]:
        op["responses"]["default"] = {"description": "no response observed",
                                      **_evidence(False, "no response seen")}
    if ep and ep.body_fields:
        props = {}
        for k, v in sorted(ep.body_fields.items()):
            basis = ("seen in a recorded request body" if v is not None
                     else "named in the front-end bundle only")
            props[k] = {"type": _type(v), **_evidence(v is not None, basis)}
        op["requestBody"] = {"content": {"application/json": {"schema": {"type": "object",
                                                                         "properties": props}}}}
    needs, basis = node.get("needs_auth"), node.get("auth_basis")
    if needs is None and ep and ep.auth_seen:
        needs, basis = True, "har_header"
    if needs is not None:
        op["security"] = [{"bearerAuth": []}] if needs else []
    op["x-preflight"] = {
        "label": lab.label if lab else "unknown",
        "activity": lab.activity if lab else "unknown",
        "documented": lab.documented if lab else None,
        "existence": {"evidence": "confirmed" if seen else "inferred",
                      "seen_in": seen or ["front-end bundle (call site only)"]},
        "auth": {"needs_login": needs, "basis": basis,
                 "evidence": "confirmed" if basis == "anonymous_probe"
                 else "inferred" if basis in ("har", "har_header") else "unknown"},
        "types": "inferred",
    }
    return op


def emit_openapi(amap: ApiMap, labels: list[Label], title: str = "Inferred API", version: str = "",
                 graph_nodes: dict[str, dict[str, Any]] | None = None,
                 excluded: set[str] | None = None) -> dict[str, Any]:
    """``labels`` from the inventory, ``graph_nodes`` from the knowledge graph (both optional extras).

    Routes only the published documentation names are left out: this document is what discovery saw.
    """
    by_key = {lab.endpoint: lab for lab in labels}
    nodes = graph_nodes or {}
    keys = set(amap.endpoints) | {k for k, lab in by_key.items() if set(lab.sources) - {"openapi"}}
    paths: dict[str, dict[str, Any]] = {}
    for key in sorted(keys - (excluded or set())):
        method, path = key.split(" ", 1)
        paths.setdefault(path, {})[method.lower()] = _operation(key, amap, by_key.get(key),
                                                                nodes.get(f"endpoint:{key}"))
    return {"openapi": "3.0.3",
            "info": {"title": title, "version": f"inferred-{version}" if version else "inferred",
                     "x-preflight": {"generated": True, "published": False,
                                     "note": "Generated from discovery evidence, not a published "
                                             "specification. Check x-preflight-evidence before relying "
                                             "on any part."}},
            "paths": paths,
            "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}}
