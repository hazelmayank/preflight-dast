"""The summaries people read first: agent map, takeover path, executive answers and coverage per class."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from preflight.execution.registry import CHECKS
from preflight.execution.verifier import Finding
from preflight.triage.triage import impact_text
from preflight.ui import views
from preflight.ui.server import app

STATIC = Path(views.__file__).parent / "static"
EMAIL = "/api/v1/agency/profile/email"


def takeover(status="Resolved", history=()):
    proof = [{"label": f"variation takeover: chain step {n}: something", "method": "POST", "path": f"/s{n}",
              "status": 200, "response": "secret-looking body", "actor": "victim_1"} for n in (2, 3, 4, 5)]
    return {"id": "FIND-INV-30", "invariant_id": f"INV-30@PATCH {EMAIL}", "kind": "account_takeover",
            "status": status, "severity": "critical", "reproduced": 2, "history": list(history),
            "evidence": {"control": [{"label": "normal", "method": "GET", "path": "/me", "status": 200}],
                         "proof": proof * 2}}


NEW = {"event": "new", "version": "v1", "detail": "reproduced 2x"}
FIXED = {"event": "resolved", "version": "v2",
         "detail": "invariant holds on v2; normal flow still passes (step 2 blocked: HTTP 403)"}


def refund(status="Ticketed"):
    f = Finding("INV-01", "refund_bound", "POST", "/r", [], [], 2, {"money_delta_inr": 4428.0}, "")
    return {"id": "FIND-INV-01", "invariant_id": "INV-01", "kind": "refund_bound", "status": status,
            "severity": "critical", "method": "POST", "endpoint": "/r", "impact": impact_text(f)}


def ask(run, tickets):
    path = views.attack_path(run, tickets)
    return {k: (a["tone"], a["answer"], a["why"]) for k, a in
            zip(("takeover", "money", "ship"), views.executive(run, tickets, path), strict=True)}


def test_an_empty_run_answers_unknown_and_never_reassures():
    got = ask({}, [])
    assert {tone for tone, _, _ in got.values()} == {"unknown"}
    assert views.attack_path({}, [])["status"] == "not run yet"
    boxes = [b for g in views.agent_map({}, [], [], {}, [], 0, 0)["groups"] for b in g["boxes"]]
    assert boxes and [b["id"] for b in boxes if b["value"] != 0] == []
    assert all(row["ran"] == row["found"] == 0 for row in views.coverage({}, []))


def test_the_takeover_path_shows_each_step_and_where_the_fix_cut_it():
    still = views.attack_path({}, [takeover("Needs Review", [NEW])])
    assert still["status"] == "possible" and [s["step"] for s in still["steps"]] == [1, 2, 3, 4, 5]
    assert [(s["method"], s["path"], s["status"]) for s in still["steps"]][:2] == [
        ("GET", "/me", 200), ("POST", "/s2", 200)]
    fixed = views.attack_path({}, [takeover("Resolved", [NEW, FIXED])])
    assert fixed["status"] == "blocked"
    assert fixed["history"] == [{"version": "v1", "result": "taken over"},
                                {"version": "v2", "result": "blocked at step 2 (HTTP 403)", "step": 2}]
    assert "simulated" in fixed["note"]
    assert "secret-looking" not in json.dumps(fixed) and "victim_1" not in json.dumps(fixed)


def test_the_executive_answers_follow_the_evidence():
    check = {"check": "account_takeover", "status": "confirmed",
             "latest": {"status": "rejected", "version": "v3"}}
    run = {"version": "v3", "checks": {"INV-30": check}, "milestones": {"v3": {"checks_done": 1.0}}}
    bad = ask(run, [takeover("Needs Review", [NEW]), refund()])
    assert bad["takeover"][:2] == ("bad", "Yes") and bad["money"][:2] == ("bad", "Yes, INR 4,428 per attempt")
    assert bad["ship"] == ("bad", "No", "2 high or critical findings are open")
    good = ask(run, [takeover("Resolved", [NEW, FIXED]), refund("Resolved")])
    assert good["takeover"][2] == "it worked on v1; v2: blocked at step 2 (HTTP 403); still blocked on v3"
    assert good["money"][0] == "ok" and good["ship"][1] == "No known blocker"
    # the same evidence while the release is still being checked: no early all-clear
    assert ask({**run, "milestones": {"v3": {}}}, [])["ship"][0] == "unknown"


def test_an_accepted_risk_is_not_shown_as_fixed():
    """A person can accept a risk, which closes the ticket. The hole is still there and the page says so."""
    run = {"version": "v3", "checks": {"INV-30": {"check": "account_takeover", "status": "confirmed"}},
           "milestones": {"v3": {"checks_done": 1.0}}}
    got = ask(run, [takeover("Accepted Risk", [NEW]), refund("Accepted Risk")])
    assert got["takeover"][:2] == ("bad", "Yes") and "a person accepted this risk" in got["takeover"][2]
    assert got["money"][0] == "bad"
    assert got["ship"][0] == "ok" and "2 accepted by a person" in got["ship"][2]
    # a person rejecting the finding is neither "yes" nor "blocked"
    assert ask(run, [takeover("Rejected", [NEW])])["takeover"][0] == "unknown"


def test_coverage_names_the_eight_classes_every_check_and_the_gaps():
    ran = {"INV-01": {"check": "refund_bound", "status": "confirmed"}}
    rows = views.coverage({"checks": ran}, [refund()])
    assert [r["title"] for r in rows] == [
        "Access control", "Business logic", "Authentication and sessions", "Injection", "API hygiene",
        "Data exposure", "Server-side risks", "Zombie and shadow APIs"]
    assert sum(len(r["checks"]) for r in rows) == len(CHECKS)  # a check of an unlisted class would be hidden
    assert all(r["not_covered"] for r in rows)
    logic = rows[1]
    assert (logic["ran"], logic["found"], logic["open"], logic["clean"]) == (1, 1, 1, 0)


@pytest.mark.parametrize("state,box", [("CHECKING", "executors"), ("PROPOSING", "planner"),
                                       ("RETESTING", "retest"), ("MONITORING", "webhook")])
def test_the_map_lights_the_part_that_is_working(state, box):
    m = views.agent_map({"state": state}, [], [], {}, [], 0, 0)
    ids = {b["id"] for g in m["groups"] for b in g["boxes"]}
    assert box in m["at_work"] and set(m["at_work"]) <= ids
    assert "human" in views.agent_map({"state": state}, [], [], {}, [], 0, 2)["at_work"]


def test_the_map_says_who_proposed_and_what_was_not_touched():
    run = {"state": "MONITORING", "llm": {"mode": "replay"},
           "invariants": [{"active": True}, {"active": False}]}
    hosts = [{"status": "found, not tested: needs a human"}, {"status": "tested through 127.0.0.1"}]
    m = views.agent_map(run, [], [{"source": "webhook"}, {"source": "poll"}], {}, hosts, 0, 0)
    box = {b["id"]: b for g in m["groups"] for b in g["boxes"]}
    assert box["planner"]["value"] == 1 and "replayed AI recording" in box["planner"]["detail"]
    assert box["webhook"]["value"] == 1 and "1 outside the scope, not tested" in box["hosts"]["detail"]


def test_the_state_api_serves_the_views_and_the_page_renders_them_as_text(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    (tmp_path / "tickets.json").write_text(json.dumps([takeover("Resolved", [NEW, FIXED])]))
    got = TestClient(app).get("/api/state").json()["views"]
    assert set(got) == {"map", "attack_path", "executive", "coverage"}
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    for part in ("answers", "map", "path", "coverage"):
        assert f'id="{part}"' in html and f'$("{part}")' in html
    body = html[html.index("function renderViews"):html.index("const LLM_MODE")]
    assert not re.search(r"innerHTML|insertAdjacentHTML|outerHTML", body)


def test_a_ticket_shows_each_value_beside_its_own_label():
    """Labels and values are separate grid cells: only two columns keep a value beside its label."""
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    rule = re.search(r"\.meta-grid \{[^}]*grid-template-columns: ([^;]+);", html).group(1)
    assert rule == "max-content minmax(0, 1fr)"
