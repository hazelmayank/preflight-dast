"""Rule-based proposals: a catalogued invariant on every endpoint the knowledge graph says it applies to.

The graph's ``applies_to`` edges come from the team-authored rules in ``knowledge.yaml``. This turns
each rule match that the LLM proposal did not already cover into an instance such as
``INV-02@GET /api/v1/invoices/{invoice_id}``, with no LLM involved, so a new endpoint gets checks on the
deploy it appears. Instances are proposals: a person still confirms them in the rulebook.

A check whose parameters carry meaning the graph cannot supply (``needs_human`` in the registry, e.g.
which prior step is required) is never instantiated here; the match is reported as skipped with that
reason instead of guessing, because a wrong guess is a false positive. The one exception is a parameter
the team wrote down in knowledge.yaml: a workflow step's ``requires:`` names the prior steps it needs, and
``parameters:`` names the allowed roles of an admin route or the reads to compare with a clean one.

A rule also fits a route that has other names than ours, through what the route stands for (``reads_as``, see
``knowledge/naming.py``). A proposal that rests on a meaning worked out from data or named by a model, not on
a listed word, goes to the queue of those a person confirms one by one. It rests on one when it would not be
there without it, or would have other parameters.
"""

from __future__ import annotations

import re
from collections.abc import Container, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from preflight.execution.registry import CheckSpec, check_for
from preflight.knowledge.graph import KnowledgeGraph
from preflight.knowledge.policy import ParamRule

from .invariant_schema import CATALOGUE, InvariantCandidate, base_id, instance_id
from .invariants import Proposal, validate_candidate

RULE_CONFIDENCE = 0.8
INFERRED_CONFIDENCE = 0.5  # the rule fits what the route was worked out to stand for, not its name
# Kinds proposed only for endpoints released after the first deploy seen (never on the first deploy, where
# every endpoint is new). They stay proposed on later deploys, so a release that drops the login check of
# such an endpoint is caught by the sweep. The anonymous call is issue 5's new-endpoint test.
NEW_ENDPOINTS_ONLY = frozenset({"anonymous_access"})


@dataclass
class RuleProposal:
    accepted: list[InvariantCandidate] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)  # {invariant, method, endpoint, reason}
    unsure: list[str] = field(default_factory=list)  # ids that rest on a route's worked-out meaning
    by_model: list[str] = field(default_factory=list)  # those of them where a model said what a route is


def propose_from_graph(graph: KnowledgeGraph, amap: dict[str, Any], taken: Iterable[InvariantCandidate],
                       parameters: Mapping[str, tuple[ParamRule, ...]] | None = None) -> RuleProposal:
    """``parameters`` is the ``parameters:`` section of knowledge.yaml."""
    known = {(e["method"], e["path"]): str(e.get("reads_as") or e["path"]) for e in amap["endpoints"]}
    covered = {(base_id(c.id), c.method, c.endpoint) for c in taken}
    out = RuleProposal()
    first = graph.deployments[0]["version"] if graph.deployments else None
    for inv, (kind, statement) in sorted(CATALOGUE.items()):
        spec = check_for(kind)
        for dst, attrs in graph.out(f"invariant:{inv}", "applies_to"):
            node = graph.nodes.get(dst, {})
            method, path = node.get("method"), node.get("path")
            if ("rule" not in attrs.get("basis", []) or (method, path) not in known
                    or node.get("agent_forbidden") or (inv, method, path) in covered):
                continue
            if kind in NEW_ENDPOINTS_ONLY and node.get("first_seen") in (None, first):
                continue  # the new-endpoint test: only endpoints released after the first deploy
            where = {"invariant": inv, "method": str(method), "endpoint": str(path)}
            if method not in spec.methods:
                out.skipped.append({**where, "reason": f"{spec.id} cannot drive a {method} request"})
                continue
            params, through = supplied(graph, kind, dst, known)
            if not params:
                params, through = written_down((parameters or {}).get(inv, ()), str(path), known, node)
            through |= called(spec, str(method), str(path), known)
            if attrs.get("by_reading"):
                through.add(dst)
            if missing := [p for p in spec.needs_human if p not in params]:
                out.skipped.append({**where, "reason": (
                    f"{spec.id} needs {', '.join(missing)}, which the knowledge graph cannot "
                    "supply; a person or the LLM has to propose it")})
                continue
            evidence = [f"knowledge.yaml applicability rule {attrs.get('selectors', [])} for {inv}"]
            if params:
                evidence.append(f"parameters the team wrote down in knowledge.yaml: {params}")
            used = [graph.nodes[n] for n in sorted(through)]
            evidence += [f"{n['method']} {n['path']} read as {n['reads_as']}: "
                         f"{n.get('reads_note') or 'its words mean the same (naming.yaml)'}" for n in used]
            sure = all(n["reads_how"] == "name" for n in used)
            raw = {"id": instance_id(inv, method, path), "kind": kind, "statement": statement,
                   "method": method, "endpoint": path, "params": params,
                   "confidence": RULE_CONFIDENCE if sure else INFERRED_CONFIDENCE, "evidence": evidence}
            try:
                out.accepted.append(validate_candidate(raw, known))
            except ValueError as exc:  # a rule match that does not validate is reported, never run
                out.skipped.append({**where, "reason": f"invalid: {exc}"})
                continue
            if not sure:
                out.unsure.append(raw["id"])
            if any(n["reads_how"] == "model" for n in used):
                out.by_model.append(raw["id"])
    return out


def settle(proposal: Proposal, rules: RuleProposal) -> dict[str, Any]:
    """Put the model's proposals and the team's rules together; returns how the two compare.

    Where both name the same check, the rule's version runs: its parameters were written by a person. What
    only the model proposed always waits for its own human decision, however sure the model says it is.
    A proposal with a bare id (an older recording) is left as it is; the rules already skip its endpoint."""
    ruled = {c.id: c for c in rules.accepted}
    kept, agreed, alone = [], [], []
    for c in proposal.accepted:
        if c.id in ruled:
            agreed.append(c.id)
            kept.append(ruled.pop(c.id))
        elif "@" in c.id and c.kind in NEW_ENDPOINTS_ONLY:
            proposal.rejected.append({"item": c.model_dump(), "reason": (
                f"{c.kind} is proposed by the rules only, for endpoints released after the first deploy")})
        else:
            if "@" in c.id:
                alone.append(c.id)
            kept.append(c)
    proposal.accepted = kept + list(ruled.values())
    proposal.sources.update({i: "rules" for i in ruled} | {i: "model_reading" for i in rules.by_model})
    proposal.low_confidence_ids = sorted(({*proposal.low_confidence_ids} - {*agreed}) | {*alone}
                                         | {*rules.unsure})
    return {"same_as_a_rule": len(agreed), "only_model": alone, "only_rules": len(ruled),
            "rejected": len(proposal.rejected)}


def supplied(graph: KnowledgeGraph, kind: str, endpoint: str, known: Container[tuple[str, str]]
             ) -> tuple[dict[str, Any], set[str]]:
    """Parameters the graph CAN supply because the team wrote them down, not because they were inferred, and
    the endpoints that count only by what they stand for.

    valid_transitions: the endpoints of the steps a workflow step ``requires:`` in knowledge.yaml
    (ticket requires pay). Nothing for any other kind."""
    required: set[str] = set()
    through: set[str] = set()
    if kind != "valid_transitions":
        return {}, through
    for step, here in graph.into(endpoint, "maps_to"):
        for req in graph.nodes.get(step, {}).get("requires", []):
            for dst, there in graph.out(f"step:{req}", "maps_to"):
                node = graph.nodes.get(dst, {})
                if (node.get("method"), node.get("path")) in known and node.get("method") == "POST":
                    required.add(str(node["path"]))
                    through |= {n for n, a in ((endpoint, here), (dst, there)) if a.get("by_reading")}
    return ({"related_endpoints": sorted(required)} if required else {}), through


def called(spec: CheckSpec, method: str, path: str, known: Mapping[tuple[str, str], str]) -> set[str]:
    """The endpoints a check calls besides its own (``sends``) that it finds only by what they stand for."""
    out: set[str] = set()
    for s in spec.sends:
        if not s.path or "{target}" in s.path or (s.when and not re.search(s.when, known[method, path])):
            continue
        routes = [(p, reads) for (m, p), reads in known.items() if m == s.method]
        if not any(re.search(s.path, p) for p, _ in routes):
            out.update([f"endpoint:{s.method} {p}" for p, reads in routes if re.search(s.path, reads)][:1])
    return out


def written_down(rules: Iterable[ParamRule], path: str, known: Mapping[tuple[str, str], str],
                 node: Mapping[str, Any]) -> tuple[dict[str, Any], set[str]]:
    """The parameters of the first ``parameters:`` rule whose path matches, and the endpoints that count only
    by what they stand for. ``related_paths`` become the mapped reads that match them; a rule that finds none
    supplies nothing, so the check is skipped.

    ``known`` gives each mapped route with what it stands for; ``node`` is the endpoint in the graph. A match
    on either name counts, and the parameters always name the real route and its own path parameter."""
    ours, names = str(node.get("reads_as") or path), node.get("reads_params") or {}
    for rule in rules:
        by_name = re.search(rule.path, path)
        if not by_name and not re.search(rule.path, ours):
            continue
        out: dict[str, Any] = {}
        through = set() if by_name else {f"endpoint:{node['method']} {path}"}
        if rule.allowed_roles:
            out["allowed_roles"] = list(rule.allowed_roles)
        tenant = names.get(rule.tenant_param, rule.tenant_param)
        if tenant and f"{{{tenant}}}" in path:
            out["tenant_param"] = tenant
        related = {p: any(re.search(r, p) for r in rule.related_paths) for (m, p), reads in known.items()
                   if m == "GET" and p != path
                   and any(re.search(r, p) or re.search(r, reads) for r in rule.related_paths)}
        if related:
            out["related_endpoints"] = sorted(related)
            through |= {f"endpoint:GET {p}" for p, own in related.items() if not own}
        return (out, through) if out else ({}, set())
    return {}, set()
