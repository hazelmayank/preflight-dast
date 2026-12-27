from pathlib import Path

import pytest

from preflight.discovery.invariants import propose_invariants, validate_candidate
from preflight.discovery.rulebook import Rulebook
from preflight.llm import LLMError, RecordedLLM
from preflight.planning.planner import plan_checks

REC = Path(__file__).resolve().parent.parent / "demo" / "recordings"
B = "/api/v1/bookings/{booking_id}"


class FakeLLM:
    name = "fake"

    def __init__(self, reply):
        self.reply, self.calls = reply, []

    def complete_json(self, task, system, payload, schema=None):
        self.calls.append(task)
        return self.reply


def _good(**kw):
    base = {"id": "INV-01", "kind": "refund_bound", "statement": "refund never exceeds paid",
            "method": "POST", "endpoint": B + "/refunds", "params": {}, "confidence": 0.9,
            "evidence": []}
    return {**base, **kw}


# -- recorded replay ------------------------------------------------------------------------
def test_replay_serves_all_eight_invariants_and_labels_the_source(api_map_dict):
    llm = RecordedLLM(REC)
    p = propose_invariants(llm, api_map_dict)
    assert [c.id for c in p.accepted] == [f"INV-0{i}" for i in range(1, 9)]
    assert p.rejected == []
    assert "hand-authored fixture" in llm.provenance("propose_invariants")["source"]


def test_the_demo_replays_an_unedited_live_answer_and_still_calls_it_a_replay(api_map_dict):
    import yaml

    config = yaml.safe_load((REC.parent / "config.yaml").read_text(encoding="utf-8"))
    llm = RecordedLLM(REC.parent.parent / config["recordings_dir"])
    said = llm.provenance("propose_invariants")
    assert llm.mode == "replay"
    assert said["source"].startswith("recorded from a live call to api.groq.com on 2026-")
    assert said["model"] == "openai/gpt-oss-120b"
    p = propose_invariants(llm, api_map_dict)
    # what the model got wrong stays in the recording, and is refused with a reason
    assert len(p.accepted) == 27 and len(p.rejected) == 3 and all(r["reason"] for r in p.rejected)


def test_low_confidence_goes_to_the_human_queue(api_map_dict):
    p = propose_invariants(RecordedLLM(REC), api_map_dict)
    assert p.low_confidence_ids == ["INV-08"]


def test_missing_recording_is_an_error(tmp_path):
    with pytest.raises(LLMError):
        RecordedLLM(tmp_path).complete_json("propose_invariants", "", {})


def test_replay_makes_no_network_calls():
    src = (Path(__file__).resolve().parent.parent / "preflight" / "llm" / "recorded.py").read_text()
    assert "httpx" not in src and "socket" not in src


# -- validation ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad,reason",
    [
        ({"kind": "tenant_isolation_read"}, "must have kind"),  # kind does not match the id
        ({"id": "INV-99"}, "not in the invariant catalogue"),
        ({"endpoint": "/api/v1/made/up"}, "not in the inferred API map"),
        ({"method": "GET"}, "not in the inferred API map"),
        ({"params": {"exfil": "x"}}, "not allowed"),
        ({"confidence": 1.5}, "schema"),
        ({"method": "TRACE"}, "schema"),
        ({"params": {"related_endpoints": ["/nope"]}, "kind": "refund_bound"}, "not allowed"),
    ],
)
def test_malformed_or_invented_proposals_are_rejected(api_map_dict, bad, reason):
    known = {(e["method"], e["path"]) for e in api_map_dict["endpoints"]}
    with pytest.raises(ValueError, match=reason):
        validate_candidate(_good(**bad), known)


def test_proposals_mix_is_filtered_not_executed(api_map_dict):
    reply = {"invariants": [_good(), _good(id="INV-02", kind="tenant_isolation_read",
                                           method="GET", endpoint=B),
                            _good(endpoint="/api/v1/ghost"), "garbage", _good()]}
    p = propose_invariants(FakeLLM(reply), api_map_dict)
    assert [c.id for c in p.accepted] == ["INV-01", "INV-02"]
    assert len(p.rejected) == 3  # ghost endpoint, non-object, duplicate


def test_reply_without_list_is_an_error(api_map_dict):
    with pytest.raises(LLMError):
        propose_invariants(FakeLLM({"nope": []}), api_map_dict)


# -- rulebook ----------------------------------------------------------------------------------
def test_rulebook_human_confirmation_flow(api_map_dict, tmp_path):
    book = Rulebook(tmp_path / "rulebook.json")
    book.propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    assert len(book.awaiting_confirmation()) == 8 and book.confirmed() == []

    with pytest.raises(PermissionError):
        book.confirm_invariants("agent-1")
    assert book.confirm_invariants("alice") == [f"INV-0{i}" for i in range(1, 8)]
    assert book.low_confidence_queue() == ["INV-08"]  # still waiting for its own decision
    assert [c.id for c in book.confirmed()] == [f"INV-0{i}" for i in range(1, 8)]

    with pytest.raises(KeyError):  # normal items cannot go through the low-confidence path
        book.confirm_low_confidence("INV-01", "alice")
    book.confirm_low_confidence("INV-08", "alice")
    assert len(book.confirmed()) == 8 and book.awaiting_confirmation() == []


def test_rulebook_reject(api_map_dict, tmp_path):
    book = Rulebook(tmp_path / "r.json")
    book.propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    book.reject_invariant("INV-08", "alice")
    book.confirm_invariants("alice")
    assert "INV-08" not in [c.id for c in book.confirmed()]


# -- planner -----------------------------------------------------------------------------------
def _confirmed(api_map_dict, tmp_path):
    book = Rulebook(tmp_path / "r.json")
    book.propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    book.confirm_invariants("alice")
    book.confirm_low_confidence("INV-08", "alice")
    return book.confirmed()


def test_one_plan_per_confirmed_invariant(api_map_dict, tmp_path):
    confirmed = _confirmed(api_map_dict, tmp_path)
    assert [p.invariant_id for p in plan_checks(confirmed)] == [c.id for c in confirmed]


def test_no_invariant_no_plan(api_map_dict, tmp_path):
    book = Rulebook(tmp_path / "r.json")
    book.propose(propose_invariants(RecordedLLM(REC), api_map_dict))
    assert plan_checks(book.confirmed()) == []  # proposed, not confirmed
    confirmed = _confirmed(api_map_dict, tmp_path)[:3]  # INV-04..08 are not confirmed
    assert [p.invariant_id for p in plan_checks(confirmed)] == ["INV-01", "INV-02", "INV-03"]


# -- running without a model --------------------------------------------------------------------
def test_the_provider_can_be_none_and_is_labelled_as_rules(monkeypatch, api_map_dict):
    from preflight.orchestrator.factory import make_llm

    monkeypatch.setenv("PREFLIGHT_LLM_PROVIDER", "none")
    llm = make_llm(cfg=None, gateway=None)  # needs no recording, no key and no gateway
    assert llm.mode == "rules" and "no AI" in llm.name
    assert propose_invariants(llm, api_map_dict).accepted == []
    assert llm.provenance("propose_invariants")["model"] == "none"
    monkeypatch.setenv("PREFLIGHT_LLM_PROVIDER", "made-up")
    with pytest.raises(LLMError, match="unknown provider"):
        make_llm(cfg=None, gateway=None)


def test_every_proposal_keeps_its_source_and_a_model_cannot_claim_another(api_map_dict, tmp_path):
    reply = {"invariants": [_good(source="rules")]}
    llm = FakeLLM(reply)
    llm.mode = "live"
    book = Rulebook(tmp_path / "r.json")
    book.propose(propose_invariants(llm, api_map_dict))
    assert book.data()["items"]["INV-01"]["source"] == "live"
    assert [(c.id, src, low) for c, src, low in book.proposed_by_model()] == [("INV-01", "live", False)]
