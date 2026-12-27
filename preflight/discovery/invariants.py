"""Ask the LLM which catalogued invariants apply to which endpoints, then validate strictly.

A proposal is accepted only if it validates against the schema, uses the catalogued kind for its id,
sets only allowed params, and names an endpoint/method that exists in the inferred map. Everything
else is rejected with a reason and never executed. Confidence below the threshold goes to the human
confirmation queue.

A reply item is ``{"id", "endpoint": "GET /path", "params": [{"name", "values"}], "confidence", "reason"}``
(see ``INVARIANTS_SCHEMA``). The kind and the statement are filled in from the catalogue. The older form,
with kind, statement and method spelled out, is still read: saved recordings use it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from preflight.execution.registry import check_for
from preflight.llm import LLMClient, LLMError

from .invariant_schema import CATALOGUE, InvariantCandidate, base_id, instance_id, param_problems
from .prompts import INVARIANTS_PROMPT_VERSION, INVARIANTS_SCHEMA, INVARIANTS_SYSTEM, map_lines

DEFAULT_LOW_CONFIDENCE = 0.6


@dataclass
class Proposal:
    accepted: list[InvariantCandidate] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)  # {"item": ..., "reason": ...}
    prompt_version: str = INVARIANTS_PROMPT_VERSION
    llm: str = ""
    low_confidence_ids: list[str] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)  # id -> "live", "replay" or "rules"
    reply: dict[str, Any] = field(default_factory=dict)  # what the model answered, as it came


def _map_index(amap: dict[str, Any]) -> set[tuple[str, str]]:
    return {(e["method"], e["path"]) for e in amap["endpoints"]}


def validate_candidate(raw: Any, known: set[tuple[str, str]]) -> InvariantCandidate:
    """Return a valid candidate or raise ValueError with a reason."""
    try:
        cand = InvariantCandidate.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(f"schema: {exc.errors()[0]['msg']}") from exc
    cat = CATALOGUE.get(base_id(cand.id))
    if cat is None:
        raise ValueError(f"{cand.id} is not in the invariant catalogue")
    if cat[0] != cand.kind:
        raise ValueError(f"{cand.id} must have kind {cat[0]}, got {cand.kind}")
    if "@" in cand.id and cand.id != instance_id(base_id(cand.id), cand.method, cand.endpoint):
        raise ValueError(f"{cand.id} does not name its own method and endpoint")
    if "@" in cand.id and cand.method not in check_for(cand.kind).methods:
        raise ValueError(f"{base_id(cand.id)} cannot be tested with a {cand.method} request")
    if problems := param_problems(cand.kind, cand.params):
        raise ValueError(problems[0])
    if (cand.method, cand.endpoint) not in known:
        raise ValueError(f"{cand.method} {cand.endpoint} is not in the inferred API map")
    for extra in cand.params.get("related_endpoints", []):
        if not any(p == extra for _, p in known):
            raise ValueError(f"related endpoint {extra} is not in the inferred API map")
    return cand


def _expand(raw: Any) -> Any:
    """A short reply item in the full form of ``InvariantCandidate``, with an id that names its endpoint."""
    if not isinstance(raw, dict) or "kind" in raw or raw.get("id") not in CATALOGUE:
        return raw  # the older form, or something validation refuses with its own reason
    method, _, path = str(raw.get("endpoint", "")).partition(" ")
    kind, statement = CATALOGUE[raw["id"]]
    params = {p["name"]: p["values"][0] if p["name"] == "tenant_param" else p["values"]
              for p in raw.get("params") or [] if isinstance(p, dict) and p.get("name") and p.get("values")}
    return {"id": instance_id(raw["id"], method, path), "kind": kind, "statement": statement,
            "method": method, "endpoint": path, "params": params, "confidence": raw.get("confidence"),
            "evidence": [str(raw.get("reason", ""))[:200]]}


def question(amap: dict[str, Any]) -> dict[str, Any]:
    return {"api_map": map_lines(amap)}


def propose_invariants(llm: LLMClient, amap: dict[str, Any],
                       low_confidence_below: float = DEFAULT_LOW_CONFIDENCE) -> Proposal:
    out = Proposal(llm=llm.name)
    out.reply = reply = llm.complete_json("propose_invariants", INVARIANTS_SYSTEM, question(amap),
                                          INVARIANTS_SCHEMA)
    items = reply.get("invariants") if isinstance(reply, dict) else None
    if not isinstance(items, list):
        raise LLMError("reply has no 'invariants' list")
    known, seen = _map_index(amap), set()
    for raw in items:
        try:
            cand = validate_candidate(_expand(raw), known)
            if cand.id in seen:
                raise ValueError(f"duplicate proposal for {cand.id}")
        except ValueError as exc:
            out.rejected.append({"item": raw, "reason": str(exc)})
            continue
        seen.add(cand.id)
        out.accepted.append(cand)
        out.sources[cand.id] = getattr(llm, "mode", "unknown")
        if cand.confidence < low_confidence_below:
            out.low_confidence_ids.append(cand.id)
    return out
