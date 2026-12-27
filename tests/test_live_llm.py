"""Live models: what is sent, how every failure ends, and what a model's proposal can and cannot do."""

from __future__ import annotations

import json

import httpx
import pytest

from preflight.discovery.invariant_schema import CATALOGUE, InvariantCandidate, instance_id
from preflight.discovery.invariants import Proposal, propose_invariants, question
from preflight.discovery.prompts import INVARIANTS_SCHEMA, INVARIANTS_SYSTEM, map_lines
from preflight.discovery.rules import RuleProposal, settle
from preflight.llm import LLMError, live
from preflight.llm.anthropic import AnthropicLLM
from preflight.llm.groq import GroqLLM
from preflight.orchestrator.factory import LIVE, make_llm
from preflight.safety.killswitch import KillSwitchEngaged
from tests.test_gateway_hardening import PUBLIC_IP, Rig, edit

KEY = "key-0123456789-abcdefghij"
BOOKING = "/api/v1/bookings/{booking_id}"
REPLY = {"invariants": [{"id": "INV-02", "endpoint": f"GET {BOOKING}", "params": [], "confidence": 0.9,
                         "reason": "returns tenant_id"}]}


def groq_reply(text, stop="stop"):
    return {"model": "openai/gpt-oss-120b", "usage": {"prompt_tokens": 3000, "completion_tokens": 900},
            "choices": [{"finish_reason": stop, "message": {"content": text}}]}


def claude_reply(text, stop="end_turn"):
    return {"model": "claude-haiku-5-5", "stop_reason": stop,
            "usage": {"input_tokens": 3000, "output_tokens": 900},
            "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text}]}


PROVIDERS = {"groq": (GroqLLM, "api.groq.com", groq_reply, "length"),
             "anthropic": (AnthropicLLM, "api.anthropic.com", claude_reply, "refusal")}


@pytest.fixture(params=sorted(PROVIDERS))
def provider(request, policy, tmp_path):
    """(client, rig, reply builder, a stop reason that means the answer is not complete)"""
    client, host, reply, stop = PROVIDERS[request.param]
    edit(policy / "scope.yaml", ("llm_hosts: []", f"llm_hosts: [{host}]"))
    rig = Rig(policy, tmp_path, dns={host: [PUBLIC_IP]})
    return client(rig.gw, KEY, "model-x", 4000), rig, reply, stop


def ask(llm):
    return llm.complete_json("propose_invariants", "system text", {"api_map": ["GET /a"]}, INVARIANTS_SCHEMA)


# -- the call -------------------------------------------------------------------------------------------
def test_a_live_call_goes_through_the_gateway_and_says_where_it_came_from(provider):
    llm, rig, reply, _ = provider
    rig.handler = lambda r: httpx.Response(200, json=reply(json.dumps(REPLY)))
    assert ask(llm) == REPLY and llm.mode == "live"
    sent = json.loads(rig.sent[0].content)
    assert sent["model"] == "model-x" and INVARIANTS_SCHEMA in _values(sent)  # held to the schema
    assert rig.events("request")[0]["data"]["channel"] == "llm"
    prov = llm.provenance("propose_invariants")
    assert prov["source"] == f"live call to {llm.url.split('/')[2]}" and prov["tokens"] == "3000 in, 900 out"
    assert KEY in str(rig.sent[0].headers.raw) and KEY not in rig.gw.audit.path.read_text()


def test_a_task_can_have_a_lower_token_limit_than_the_others(provider):
    llm, rig, reply, _ = provider
    llm = type(llm)(rig.gw, KEY, "model-x", 4000, {"map_routes": 900})
    rig.handler = lambda r: httpx.Response(200, json=reply(json.dumps(REPLY)))
    for task in ("propose_invariants", "map_routes"):
        llm.complete_json(task, "s", {}, INVARIANTS_SCHEMA)
    limits = [json.loads(r.content) for r in rig.sent]
    assert [b.get("max_tokens") or b["max_completion_tokens"] for b in limits] == [4000, 900]


def _values(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _values(v)


def test_every_failure_is_an_llm_error_so_the_rules_can_go_on(provider):
    llm, rig, reply, stop = provider
    good = json.dumps(REPLY)
    for response in (httpx.Response(500), httpx.Response(401, json={"error": "bad key"}),
                     httpx.Response(200, json=reply(good, stop)), httpx.Response(200, json=reply("not json")),
                     httpx.Response(200, json={"unexpected": 1}), httpx.Response(200, text="<html>")):
        rig.t += 600  # past any backoff of the call before
        rig.handler = lambda r, response=response: response
        with pytest.raises(LLMError):
            ask(llm)

    def down(request):
        raise httpx.ConnectError("no route")
    rig.t += 600
    rig.handler = down
    with pytest.raises(LLMError, match="could not be called"):
        ask(llm)


def test_the_provider_limit_is_waited_out_once_when_it_is_short(provider, monkeypatch):
    llm, rig, reply, _ = provider
    slept = []
    monkeypatch.setattr(live.time, "sleep", slept.append)
    answers = [httpx.Response(429, headers={"retry-after": "7"}),
               httpx.Response(200, json=reply(json.dumps(REPLY)))]
    rig.handler = lambda r: answers.pop(0)
    assert ask(llm) == REPLY and slept == [7.0]
    for headers in ({"retry-after": "120"}, {"retry-after": "soon"}, {}):
        rig.handler = lambda r, headers=headers: httpx.Response(429, headers=headers)
        with pytest.raises(LLMError, match="429"):
            ask(llm)
    assert slept == [7.0]


def test_the_kill_switch_stops_a_live_call_and_is_not_taken_for_a_model_failure(provider):
    llm, rig, _, _ = provider
    rig.gw.killswitch.engage("test", by="alice")
    with pytest.raises(KillSwitchEngaged):
        ask(llm)
    assert rig.sent == []


def test_with_the_shipped_scope_a_live_model_cannot_be_reached(policy, tmp_path):
    rig = Rig(policy, tmp_path)
    for client, *_ in PROVIDERS.values():
        with pytest.raises(LLMError, match="ScopeViolation"):
            ask(client(rig.gw, KEY, "m", 100))
    assert rig.sent == [] and rig.lookups == []


def test_a_live_provider_needs_its_key_from_the_environment(monkeypatch, policy, tmp_path):
    gw = Rig(policy, tmp_path).gw
    for name, (_, key_name) in LIVE.items():
        monkeypatch.setenv("PREFLIGHT_LLM_PROVIDER", name)
        monkeypatch.delenv(key_name, raising=False)
        with pytest.raises(LLMError, match=key_name):
            make_llm(None, gw)
        monkeypatch.setenv(key_name, KEY)
        assert make_llm(None, gw).name == name


# -- the question ---------------------------------------------------------------------------------------
def test_the_question_is_small_and_holds_no_value(api_map_dict):
    lines = map_lines(api_map_dict)
    assert len(lines) == len(api_map_dict["endpoints"])
    examples = {v for e in api_map_dict["endpoints"] for vs in e["examples"].values() for v in vs
                if len(v) > 5}
    assert examples and not [v for v in examples if v in json.dumps(lines)]
    # Groq's free plan allows about 8,000 tokens a minute with the answer; at least 3 characters a token
    assert (len(INVARIANTS_SYSTEM) + len(json.dumps(question(api_map_dict)))) / 3 < 4500
    assert all(inv in INVARIANTS_SYSTEM for inv in CATALOGUE)


def test_the_question_changes_only_when_the_shape_of_the_api_does(api_map_dict):
    asked = question(api_map_dict)
    more = json.loads(json.dumps(api_map_dict))
    more["endpoints"][0]["examples"] = {"id": ["new-value"]}
    more["endpoints"][0]["statuses"] = [418]
    assert question(more) == asked
    more["endpoints"].append({"method": "GET", "path": "/new"})
    assert question(more) != asked


def test_the_reply_schema_is_strict_everywhere():
    objects = [o for o in _walk(INVARIANTS_SCHEMA) if o.get("type") == "object"]
    assert len(objects) == 3
    assert all(o["additionalProperties"] is False and set(o["required"]) == set(o["properties"])
               for o in objects)


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)


# -- the reply ------------------------------------------------------------------------------------------
class Says:
    name, mode = "fake", "live"

    def __init__(self, *items):
        self.items = [{"params": [], "confidence": 0.9, "reason": "r", **i} for i in items]

    def complete_json(self, task, system, payload, schema=None):
        return {"invariants": self.items}


def test_one_invariant_can_be_named_on_several_endpoints(api_map_dict):
    admin = "GET /api/v1/admin/tenants/{tenant_id}/users"
    p = propose_invariants(Says(
        {"id": "INV-02", "endpoint": f"GET {BOOKING}"},
        {"id": "INV-02", "endpoint": "GET /api/v1/invoices/{invoice_id}"},
        {"id": "INV-03", "endpoint": admin, "params": [{"name": "allowed_roles", "values": ["admin"]},
                                                      {"name": "tenant_param", "values": ["tenant_id"]}]},
        {"id": "INV-02", "endpoint": f"GET {BOOKING}"},  # twice
        {"id": "INV-02", "endpoint": "GET /made/up"},
        {"id": "INV-01", "endpoint": f"GET {BOOKING}"},  # a refund check cannot be sent as a GET
        {"id": "INV-03", "endpoint": admin, "params": [{"name": "related_endpoints", "values": ["/x"]}]},
        {"id": "INV-99", "endpoint": f"GET {BOOKING}"}, {"id": "INV-02"}, {"id": "INV-02", "endpoint": 7},
    ), api_map_dict)
    assert [c.id for c in p.accepted] == [
        f"INV-02@GET {BOOKING}", "INV-02@GET /api/v1/invoices/{invoice_id}", f"INV-03@{admin}"]
    assert p.accepted[0].statement == CATALOGUE["INV-02"][1]  # the catalogue's words, not the model's
    assert p.accepted[2].params == {"allowed_roles": ["admin"], "tenant_param": "tenant_id"}
    assert len(p.rejected) == 7


def candidate(inv, method, path, **kw):
    kind, statement = CATALOGUE[inv]
    return InvariantCandidate(id=instance_id(inv, method, path), kind=kind, statement=statement,
                              method=method, endpoint=path, **{"confidence": 0.99, **kw})


def test_a_team_rule_decides_the_parameters_and_a_model_only_check_needs_its_own_decision():
    users = "/api/v1/admin/tenants/{tenant_id}/users"
    proposal = Proposal(accepted=[
        candidate("INV-03", "GET", users, params={"allowed_roles": ["sub_agent"]}),  # the model is wrong here
        candidate("INV-16", "GET", "/api/v1/things/{id}"),
        candidate("INV-32", "GET", "/api/v1/public")])
    proposal.sources = {c.id: "live" for c in proposal.accepted}
    proposal.low_confidence_ids = [proposal.accepted[0].id]
    rules = RuleProposal(accepted=[candidate("INV-03", "GET", users, params={"allowed_roles": ["admin"]}),
                                   candidate("INV-02", "GET", BOOKING)])
    compared = settle(proposal, rules)
    by_id = {c.id: c for c in proposal.accepted}
    assert by_id[f"INV-03@GET {users}"].params == {"allowed_roles": ["admin"]}
    assert proposal.low_confidence_ids == ["INV-16@GET /api/v1/things/{id}"]  # though the model was 0.99 sure
    assert proposal.sources[f"INV-02@GET {BOOKING}"] == "rules" and len(proposal.accepted) == 3
    assert compared == {"same_as_a_rule": 1, "only_model": ["INV-16@GET /api/v1/things/{id}"],
                        "only_rules": 1, "rejected": 1}
