"""Ask a model what the routes that our words, recorded ids and shapes do not explain stand for.

The model sees names only (``prompts.map_lines``) and may only pick an entry of the ``routes:`` list in
``naming.yaml``. Code checks each answer (``Reader.accept``); one that cannot be that route is dropped with
its reason. An accepted answer proposes nothing by itself: the team's rules then fit the route, and each check
that rests on it waits for its own human decision. An answer never reaches the gateway.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from preflight.knowledge.naming import Reader
from preflight.llm import LLMClient, LLMError
from preflight.recon.api_map import ApiMap

from .prompts import ROUTES_PROMPT_VERSION, map_lines, routes_schema, routes_system

TASK = "map_routes"


@dataclass
class RouteMapping:
    asked: list[str] = field(default_factory=list)  # "METHOD /path"
    accepted: dict[str, str] = field(default_factory=dict)  # "METHOD /path" -> the entry of naming.yaml
    none: list[str] = field(default_factory=list)  # the model says no entry fits
    rejected: list[dict[str, str]] = field(default_factory=list)  # {endpoint, means, reason}
    prompt_version: str = ROUTES_PROMPT_VERSION
    reply: dict[str, Any] = field(default_factory=dict)


def question(amap: ApiMap) -> dict[str, Any]:
    """The unread routes as the model sees them, and what is known about the others. Empty: nothing to ask."""
    if amap.reader is None or not (unread := amap.reader.unread()):
        return {}
    endpoints = amap.to_dict()["endpoints"]
    asked = [e for e in endpoints if f"{e['method']} {e['path']}" in unread]
    return {"routes": map_lines({"endpoints": asked}),
            "known": [f"{e['method']} {e['path']} is {e.get('reads_as') or e['path']}" for e in endpoints
                      if f"{e['method']} {e['path']}" not in unread]}


def map_routes(llm: LLMClient, amap: ApiMap) -> RouteMapping:
    """Ask the model and put what holds into ``amap.reader``. Raises LLMError without a usable answer."""
    reader = amap.reader
    if reader is None or not (asked := question(amap)):
        return RouteMapping()
    routes = reader.naming.routes
    reply = llm.complete_json(TASK, routes_system(routes), asked, routes_schema(routes))
    return apply(reader, reply, getattr(llm, "name", "model"))


def apply(reader: Reader, reply: dict[str, Any], model: str) -> RouteMapping:
    items = reply.get("routes") if isinstance(reply, dict) else None
    if not isinstance(items, list):
        raise LLMError("reply has no 'routes' list")
    out = RouteMapping(asked=reader.unread(), reply=reply)
    for raw in items:
        item = raw if isinstance(raw, dict) else {}
        key, means = str(item.get("endpoint", ""))[:200], str(item.get("means", ""))[:200]
        if means == "none":
            out.none.append(key)
            continue
        try:
            why = f"{model} says so: {str(item.get('reason', ''))[:120]}"
            reader.accept(key, means, why)
        except ValueError as exc:
            out.rejected.append({"endpoint": key, "means": means, "reason": str(exc)})
            continue
        out.accepted[key] = means
    return out
