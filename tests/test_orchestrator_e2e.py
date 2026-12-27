"""The full loop in-process: detect -> map -> propose -> confirm -> check -> ticket -> fix -> auto-close."""

import json
import re
import threading
import time
from pathlib import Path

import httpx
import pytest

from preflight.discovery.invariant_schema import base_id
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.execution.client import Blocked, Inconclusive
from preflight.execution.oracle import Account
from preflight.llm import LLMError, RecordedLLM, RulesOnly
from preflight.orchestrator import watcher
from preflight.orchestrator.config import Config
from preflight.orchestrator.machine import Orchestrator
from preflight.safety.approval import ApprovalQueue
from preflight.safety.gateway import Gateway
from preflight.safety.vault import load_personas
from target import gen_data
from target.app import app
from target.store import DEPLOY_TOKEN, PASSWORD
from tests.conftest import SAFETY, free_port, start_server

ROOT = Path(__file__).resolve().parent.parent


INV02_INVOICES = "INV-02@GET /api/v1/invoices/{invoice_id}"
# every ticket the vulnerable v1.0.0 build must produce. The rule-based instances come from knowledge.yaml
# with no LLM: S02 (invoice read), S03 (role), S05/S06 (client price/markup), S07 (pax), S10 (ticket),
# S30 (coupon), S31 (rebook), S32 (payout), and (Issue 8) S16, the v0 booking read that answers with no
# login while v1 refuses (INV-17).
FIRST_DEPLOY = sorted(["INV-01", "INV-02", INV02_INVOICES, "INV-03", "INV-05", "INV-06", "INV-08",
                       "INV-06@POST /api/v1/bookings/{booking_id}/ticket",
                       "INV-17@GET /api/v0/bookings/{booking_id}",
                       "INV-18@PATCH /api/v1/users/{user_id}", "INV-19@POST /api/v1/bookings",
                       "INV-20@POST /api/v1/bookings", "INV-21@POST /api/v1/holds",
                       "INV-22@POST /api/v1/bookings/{booking_id}/coupon",
                       "INV-23@POST /api/v1/bookings/{booking_id}/rebook",
                       "INV-24@POST /api/v1/wallet/payouts",
                       # issue 7: identity and session (S18, S19, S21-S25, S27, S28, the takeover chain),
                       # injection (S12, S37), server side (S13, S14, S34), API hygiene (S20, S35, S36, S40)
                       "INV-09@POST /api/v1/auth/password-reset/confirm",
                       "INV-10@PATCH /api/v1/agency/profile/email",
                       "INV-11@POST /api/v1/auth/logout", "INV-11@POST /api/v1/auth/password-reset/confirm",
                       "INV-11@POST /api/v1/me/password", "INV-12@GET /api/v1/search",
                       "INV-13@POST /api/v1/suppliers/test-connection", "INV-14@POST /webhooks/supplier",
                       "INV-14@POST /webhooks/supplier/v1",  # S38, the retired callback (Issue 8)
                       "INV-15@POST /api/v1/customers/{customer_id}/documents",
                       "INV-16@GET /api/v1/invoices/{invoice_id}", "INV-26@POST /api/v1/auth/login",
                       "INV-27@POST /api/v1/auth/step-up", "INV-28@POST /api/v1/auth/password-reset/request",
                       "INV-30@PATCH /api/v1/agency/profile/email", "INV-31@POST /api/v1/auth/login",
                       "INV-33@GET /api/v1/auth/continue", "INV-34@GET /api/v1/partner/bookings",
                       "INV-35@POST /api/v1/agency/templates/preview",
                       # Round 2: self-service sign-up honours a client-supplied role (S42)
                       "INV-36@POST /api/v1/auth/register"])
TAKEOVER = "INV-30@PATCH /api/v1/agency/profile/email"
# Issue 9: INV-08 is two independent findings, so two tickets: lower roles read internal and personal fields
# on the booking read (S15), and the internal debug route answers with no login (S17)
FIRST_TICKETS = sorted(FIRST_DEPLOY + ["INV-08"])


def opened(t):
    """The events a ticket is filed with (Issue 9): high and critical findings wait for a named human."""
    review = t["severity"] in ("high", "critical")
    return ["new", "needs review"] if review else ["new", "confirmed", "ticketed"]


def resolved_by_retest(t):
    """...and then a retest on the fixed build: a ticketed finding records the deploy as a candidate fix."""
    review = t["severity"] in ("high", "critical")
    return opened(t) + (["retesting"] if review else ["fix deployed", "retesting"]) + ["resolved"]


@pytest.fixture
def rig(tmp_path):
    port = free_port()
    pol = tmp_path / "policy"
    pol.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        t = (SAFETY / name).read_text()
        t = re.sub(r"- 8000", f"- {port}", t).replace("requests_per_second: 6", "requests_per_second: 500")
        (pol / name).write_text(t.replace("burst: 10", "burst: 500"))
    server, th = start_server(app, port)  # fails, never hangs, if the server could not start (port taken)
    base = f"http://127.0.0.1:{port}"

    def deploy(version, mode, reset, patched=(), features=()):
        r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                       json={"version": version, "mode": mode, "reset": reset, "patched": list(patched),
                             "features": list(features)})
        assert r.status_code == 200

    data = tmp_path / "data"
    data.mkdir()
    import random

    rows = gen_data.access_logs(90, random.Random(20261119))
    (data / "j.har").write_text(json.dumps(gen_data.journeys()))
    (data / "l90.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    (data / "l30.jsonl").write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    (data / "accounts.yaml").write_text(json.dumps({"personas": gen_data.identity_personas()}))
    out = tmp_path / "out"
    cfg = Config(
        root=ROOT, base_url=base, har=data / "j.har", logs_30d=data / "l30.jsonl",
        logs_90d=data / "l90.jsonl",
        accounts=[Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD) for t in ("acme", "beta")
                  for r, e in (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))],
        out_dir=out, recordings_dir=ROOT / "demo" / "recordings", approval_wait_s=20,
        confirm_wait_s=20, poll_s=0.2, monitor_timeout_s=30, personas=load_personas(data / "accounts.yaml"))
    gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                 reserved_path=pol / "reserved_actions.yaml")
    orch = Orchestrator(cfg, gw, RecordedLLM(cfg.recordings_dir))
    stop = threading.Event()

    def human(confirm=True):
        book, queue = Rulebook(out / "rulebook.json"), ApprovalQueue(out / "approvals.json")
        while not stop.is_set():
            if confirm and book.awaiting_confirmation():  # whatever is new on each deploy
                book.confirm_invariants("alice")
                for low in book.low_confidence_queue():
                    book.confirm_low_confidence(low, "alice")
            for rec in queue.pending():
                try:
                    queue.approve(rec["id"], "alice")
                except KeyError:
                    pass
            time.sleep(0.02)

    yield orch, deploy, human, stop
    stop.set()
    gw.close()
    server.should_exit = True
    th.join(timeout=5)


def stop_after(orch, cycles):
    """Stop the run once ``cycles`` deploys are processed and it is watching again."""
    def watch():
        while not (orch.cycles >= cycles and orch.state == "MONITORING"):
            time.sleep(0.02)
        orch.stop("test: all deploys processed")
    threading.Thread(target=watch, daemon=True).start()


def test_full_loop_deploy_to_auto_close(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def fix():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"

    tickets = orch.tickets.all()
    # INV-02 also runs on the invoice read because a knowledge.yaml rule matches it (S02)
    assert sorted(t["invariant_id"] for t in tickets) == FIRST_TICKETS
    assert all(t["status"] == "Resolved" for t in tickets)
    for t in tickets:
        assert t["owner"]["team"] and t["curl"] and t["suggested_fix"] and t["impact"]
        assert t["severity_reasons"] and t["confidence"] and t["repro"] and t["root_cause_key"]
        # who it affects: every account, journey e-mail and persona that sent the proof is known
        roles, tenants = t["scope"]["roles"], t["scope"]["tenants"]
        assert roles and (tenants or roles == ["anonymous"]), t["id"]
        assert [h["event"] for h in t["history"]] == resolved_by_retest(t)  # was ["opened", "resolved"]
        assert all(h["version"] in ("v1.0.0", "v1.1.0") and h["ts"] for h in t["history"])
        assert t["time_to_fix_s"] >= 0 and t["time_to_retest_s"] >= 0 and t["resolved_on_version"] == "v1.1.0"
        # the check table agrees with the ticket, also for a check that only the retest ran again
        check = orch.checks[t["invariant_id"]]
        assert (check["after_fix"], check["latest"]["status"]) == ("rejected", "rejected")
        assert check["latest"]["version"] == "v1.1.0"
    inv08 = sorted((t["cause"], t["endpoint"]) for t in tickets if t["invariant_id"] == "INV-08")
    assert inv08 == [("internal-route", "/internal/debug/config"),
                     ("role-fields", "/api/v1/bookings/{booking_id}")]
    assert orch.sweeps == {"v1.1.0": []}  # the regression sweep of the fixed build found nothing
    # the account-takeover chain ran through the orchestrator: one finding with every step proven on the
    # vulnerable build; on the fixed build its check is clean (step 2 is refused), and so is every legitimate
    # flow the fixed build's sweep ran
    chain = next(t for t in tickets if t["invariant_id"] == TAKEOVER)
    assert chain["kind"] == "account_takeover" and chain["severity"] == "critical"
    assert orch.checks[TAKEOVER]["status"] == "confirmed"
    assert chain["history"][-1]["event"] == "resolved" and "step 2 blocked" in chain["history"][-1]["detail"]

    # INV-08 keeps every violating request, now split by cause (Issue 9; was one ticket holding both): the
    # booking read (PII, margin) on one ticket and the debug route on the other, each with only its own proof
    leaked = {t["cause"]: {e["path"].rsplit("/", 1)[0] for e in t["evidence"]["proof"]}
              for t in tickets if t["invariant_id"] == "INV-08"}
    assert leaked == {"role-fields": {"/api/v1/bookings"}, "internal-route": {"/internal/debug"}}

    # milestones for metrics.json, in order, for both deploys
    m1, m2 = orch.rs.data["milestones"]["v1.0.0"], orch.rs.data["milestones"]["v1.1.0"]
    assert m1["detected"] < m1["first_finding"] < m1["checks_done"] <= m1["cycle_done"]
    assert m2["detected"] < m2["checks_done"] <= m2["cycle_done"] and "first_finding" not in m2
    assert m1["cycle_done"] < m2["detected"]

    states =[e["state"] for e in orch.rs.data["events"]]
    for s in ("DETECTING", "MAPPING", "PROPOSING", "AWAITING_CONFIRM", "PLANNING", "CHECKING",
              "REPORTING", "MONITORING", "RETESTING", "STOPPED"):
        assert s in states, s
    assert states.index("AWAITING_CONFIRM") < states.index("CHECKING")  # no checks before a human confirms

    saf = orch.safety_summary()
    assert saf["out_of_scope_sent"] == 0 and saf["audit_chain_ok"] and saf["held_for_approval"] > 0
    assert orch.rs.data["scoreboard"]["deploy_to_first_proof_s"] > 0
    assert "hand-authored fixture" in orch.rs.data["llm"]["source"]
    actions = [json.loads(x) for x in orch.gw.audit.path.read_text().splitlines()
               if '"agent_action"' in x]
    assert {a["data"]["action"] for a in actions} == {"propose_invariants", "propose_from_rules",
                                                      "plan_checks"}
    llm_actions = [a for a in actions if a["data"]["action"] == "propose_invariants"]
    assert all(a["data"]["prompt_version"] and a["data"]["mode"] == "replay" for a in llm_actions)
    # planning is code: a copy of what was confirmed, so no model or prompt is behind a plan
    assert all(a["data"]["planner"] == "code" for a in actions if a["data"]["action"] == "plan_checks")
    rules = next(a for a in actions if a["data"]["action"] == "propose_from_rules")
    assert INV02_INVOICES in rules["data"]["accepted"]  # the rule-based instances are on the chain too

    # the knowledge graph was built for both deploys and persisted
    graph = json.loads((orch.cfg.out_dir / "knowledge_graph.json").read_text())
    assert [d["version"] for d in graph["deployments"]] == ["v1.0.0", "v1.1.0"]
    assert [d["active_discovery"] for d in graph["deployments"]] == [True, False]
    assert graph["deployments"][1]["added"] == graph["deployments"][1]["removed"] == []
    users = graph["nodes"]["endpoint:GET /api/v1/users"]
    assert users["roles_denied"] == ["agent", "sub_agent"] and users["active_evidence_from"] == "v1.0.0"
    assert graph["nodes"]["workflow:booking_lifecycle"]["observed"] is True
    assert PASSWORD not in json.dumps(graph) and "@acme.test" not in json.dumps(graph)
    events = [json.loads(x)["event"] for x in orch.gw.audit.path.read_text().splitlines()]
    assert events.count("knowledge_graph") == 3  # v1 passive, v1 active, v1.1 passive


def test_nothing_runs_until_a_human_confirms(rig):
    orch, deploy, human, stop = rig
    orch.cfg.confirm_wait_s = 1.0
    deploy("v1.0.0", "vulnerable", True)
    assert orch.run() == "timeout"
    assert orch.checks == {} and orch.tickets.all() == []


def test_kill_switch_pauses_the_run(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def kill():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("operator pressed the kill switch")

    def give_up():  # nobody releases it; the operator ends the run
        while orch.state != "PAUSED_SAFETY":
            time.sleep(0.01)
        time.sleep(0.5)
        assert orch.state == "PAUSED_SAFETY"  # still waiting: it does not resume by itself
        orch.stop("test: operator ends the run")

    threading.Thread(target=kill, daemon=True).start()
    threading.Thread(target=give_up, daemon=True).start()
    assert orch.run() == "paused"
    assert orch.state == "PAUSED_SAFETY" and orch.rs.data["safety"]["kill_switch"] is True
    assert all(t["status"] in ("Needs Review", "Ticketed") for t in orch.tickets.all())


def test_a_named_person_releases_the_kill_switch_and_the_run_carries_on(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    seen = []

    def kill_then_release():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("operator pressed the kill switch")
        while orch.state != "PAUSED_SAFETY":
            time.sleep(0.01)
        time.sleep(0.3)
        seen.append(orch.state)
        orch.gw.killswitch.human_release("alice")

    threading.Thread(target=kill_then_release, daemon=True).start()
    stop_after(orch, 1)
    assert orch.run() == "stopped"
    assert seen == ["PAUSED_SAFETY"]  # it waited for the person
    assert sorted(t["invariant_id"] for t in orch.tickets.all()) == FIRST_TICKETS  # the deploy was finished
    msgs = [e["msg"] for e in orch.rs.data["events"]]
    assert any("kill switch released; resuming" in m for m in msgs)
    actions = [json.loads(x)["data"].get("action") for x in orch.gw.audit.path.read_text().splitlines()]
    assert "resume_after_safety_pause" in actions
    assert orch.safety_summary()["audit_chain_ok"]


def test_an_integrity_stop_is_not_resumed(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def trip():
        while orch.state != "CHECKING":
            time.sleep(0.01)
        orch.gw.killswitch.engage("policy file tampered: scope.yaml", by="gateway")

    threading.Thread(target=trip, daemon=True).start()
    watchdog = threading.Timer(15, orch.stop, args=("test watchdog: it waited for a release",))
    watchdog.start()
    assert orch.run() == "paused"  # returns without waiting for a release
    watchdog.cancel()
    msgs = [e["msg"] for e in orch.rs.data["events"]]
    assert any("not resumed in this process" in m for m in msgs)


DOCS = "INV-02@GET /api/v1/bookings/{booking_id}/documents"


def test_four_deploys_new_endpoint_fix_and_regression_in_one_run(rig):
    """v1.0.0 vulnerable -> v1.1.0 fixed -> v1.2.0 adds an endpoint with its own bug (S29) -> v1.3.0
    brings S08 back. One run, still watching at the end."""
    from target import bugs

    orch, deploy, human, stop = rig
    feature = ["booking_documents"]
    later = [("v1.1.0", "fixed", [], []),
             ("v1.2.0", "vulnerable",
              bugs.BUG_IDS + bugs.LOGIC_BUG_IDS + bugs.BRIEF_BUG_IDS + bugs.INVENTORY_BUG_IDS
              + bugs.BONUS_BUG_IDS,
              feature),  # only S29 is live
             ("v1.3.0", "vulnerable", [b for b in bugs.BUG_IDS if b != "S08"] + ["S29"] + bugs.LOGIC_BUG_IDS
              + bugs.BRIEF_BUG_IDS + bugs.INVENTORY_BUG_IDS + bugs.BONUS_BUG_IDS, feature)]
    status, watching = {}, []

    def driver():
        for k, (version, mode, patched, features) in enumerate(later, start=1):
            while not (orch.cycles >= k and orch.state == "MONITORING"):
                time.sleep(0.02)
            status[orch.snapshot.version] = {t["invariant_id"]: t["status"] for t in orch.tickets.all()}
            deploy(version, mode, False, patched, features)
        while not (orch.cycles >= 4 and orch.state == "MONITORING"):
            time.sleep(0.02)
        status["v1.3.0"] = {t["invariant_id"]: t["status"] for t in orch.tickets.all()}
        time.sleep(0.5)
        watching.append(orch.state)
        orch.stop("test: four deploys processed")

    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    threading.Thread(target=driver, daemon=True).start()
    assert orch.run() == "stopped"
    assert watching == ["MONITORING"]  # still monitoring after the last deploy

    first = FIRST_DEPLOY  # one key per invariant: INV-08's two tickets share theirs
    # open on the vulnerable build: high and critical wait for review, the rest are ticketed (was {"Open"})
    assert sorted(status["v1.0.0"]) == first
    assert set(status["v1.0.0"].values()) == {"Needs Review", "Ticketed"}
    assert set(status["v1.1.0"].values()) == {"Resolved"}  # auto-closed by the fix
    assert status["v1.2.0"][DOCS] in ("Needs Review", "Ticketed")  # caught on the deploy that added it
    assert status["v1.3.0"]["INV-01"] == "Reopened" and status["v1.3.0"][DOCS] == "Resolved"
    assert all(v == "Resolved" for k, v in status["v1.3.0"].items() if k != "INV-01")
    # regression sweeps: clean on the fixed build and on v1.2.0, only S08's check on v1.3.0
    assert orch.sweeps == {"v1.1.0": [], "v1.2.0": [], "v1.3.0": ["INV-01"]}
    inv01 = next(t for t in orch.tickets.all() if t["invariant_id"] == "INV-01")
    # was ["opened", "resolved", "reopened"]: INV-01 is critical, so it waited for review until the fix
    assert [h["event"] for h in inv01["history"]] == ["new", "needs review", "retesting", "resolved",
                                                      "reopened"]

    # the inventory diff names the new endpoint, and nothing changed on the other deploys
    graph = json.loads((orch.cfg.out_dir / "knowledge_graph.json").read_text())
    diffs = {d["version"]: (d["added"], d["removed"], d["changed"]) for d in graph["deployments"]}
    assert diffs["v1.2.0"] == (["endpoint:GET /api/v1/bookings/{booking_id}/documents"], [], [])
    assert diffs["v1.1.0"] == diffs["v1.3.0"] == ([], [], [])

    # only the new endpoint's proposal needed a person after the first deploy
    book = [json.loads(x)["data"] for x in orch.gw.audit.path.read_text().splitlines()
            if json.loads(x)["event"] == "rulebook"]
    # v1.0.0: 8 from the recorded LLM fixture + 44 knowledge.yaml instances. Issue 6 added 11 of them:
    # INV-18..25 (8), INV-06 on ticket, and INV-07 (another agency) on the new coupon and rebook routes.
    # Issue 7 added 24: INV-09..15, INV-26..31 and INV-33..35 (INV-11 on 3 routes) and INV-16 on 7 id reads.
    # Issue 8 added 2: INV-17 on GET /api/v0/bookings/{booking_id} and INV-14 on the retired callback.
    # Round 2 added 1: INV-36 (sign-up privilege) on POST /api/v1/auth/register.
    # Not proposed by rule: INV-08 (needs a person to name the paired endpoints) and INV-04 on
    # POST /bookings (INV-19 is the price check there).
    # v1.2.0: the new documents read gets INV-02, INV-16 and INV-32 (an anonymous call, new endpoints only).
    proposed = 52
    assert [b["new"] for b in book] == [proposed, 0, 3, 0]
    assert [b["carried"] for b in book[1:]] == [proposed, proposed, proposed + 3]
    docs_ticket = next(t for t in orch.tickets.all() if t["invariant_id"] == DOCS)
    assert docs_ticket["opened_on_version"] == "v1.2.0"
    m = orch.rs.data["milestones"]["v1.2.0"]
    assert m["detected"] < m["first_finding"] < m["checks_done"]
    assert (m["event"] <= m["detected"] < m["inventory_ready"] < m["checks_selected"] <= m["first_check"]
            <= m["first_finding_changed_endpoint"] < m["checks_done"])
    assert "first_finding_changed_endpoint" not in orch.rs.data["milestones"]["v1.1.0"]  # nothing new there
    assert orch.safety_summary()["out_of_scope_sent"] == 0 and orch.safety_summary()["audit_chain_ok"]
    # Issue 9: the ticket's repro.sh rebuilds the prior state and reproduces S08 on the build that brought it
    # back (v1.3.0, still deployed), with nothing but the test accounts' own logins filled in
    _reproduce(orch, inv01)


def _reproduce(orch, ticket):
    import os
    import shutil
    import subprocess

    from preflight.execution.repro import _var
    from preflight.reporting.repro_script import placeholders

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    env, logins = {**os.environ, "BASE_URL": orch.cfg.base_url}, {}
    for name in placeholders(ticket["repro"]):
        actor = next(a for a in orch.cfg.accounts if name.endswith(("_" + _var(a.name), "_" + _var(a.email))))
        if actor.name not in logins:  # the developer's own login, outside the agent and its gateway
            logins[actor.name] = httpx.post(f"{orch.cfg.base_url}/api/v1/auth/login", timeout=10,
                                            json={"email": actor.email, "password": actor.password}).json()
        key = "token" if name.startswith("TOKEN_") else "csrf_token"
        assert key == "token" or "CSRF" in name, f"unexpected placeholder {name}"
        env[name] = logins[actor.name][key]
    script = orch.cfg.out_dir / "tickets" / ticket["repro_sh"]
    assert subprocess.run([bash, "-n", str(script)]).returncode == 0
    res = subprocess.run([bash, str(script)], env=env, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0 and "reproduced" in res.stdout, res.stdout + res.stderr


# -- the model is optional ------------------------------------------------------------------------
def test_the_whole_loop_works_with_no_model_at_all(rig):
    """provider: none. The team's rules alone find every issue the replayed proposals find, on the same
    endpoints, and nothing on screen or in the audit log calls it AI."""
    orch, deploy, human, _ = rig
    orch.llm = RulesOnly()
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def fix():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"
    tickets = orch.tickets.all()
    assert sorted(base_id(t["invariant_id"]) for t in tickets) == sorted(base_id(i) for i in FIRST_TICKETS)
    assert all(t["status"] == "Resolved" for t in tickets) and orch.sweeps == {"v1.1.0": []}
    assert orch.rs.data["llm"]["mode"] == "rules" and orch.rs.data["llm"]["model"] == "none"
    assert {i["source"] for i in orch.rs.data["invariants"]} == {"rules"}
    said = [a for a in _audit(orch, "agent_action") if a["action"] == "propose_invariants"]
    assert [(a["mode"], a["prompt_version"], a["accepted"]) for a in said] == [("rules", "none", [])] * 2


class FakeLive:
    """Stands in for a live model: names one check a rule also names, one no rule names and one invention."""
    name, mode = "fake-live", "live"

    def __init__(self):
        self.asked = []

    def complete_json(self, task, system, payload, schema=None):
        self.asked.append(payload)
        named = [("INV-01", f"POST {REFUNDS}"), ONLY_MODEL, ("INV-02", "GET /api/v1/made/up")]
        return {"invariants": [{"id": inv, "endpoint": where, "params": [], "confidence": 0.9, "reason": "r"}
                               for inv, where in named]}

    def provenance(self, task):
        return {"source": "live call to a test double", "model": "fake-1"}


REFUNDS = "/api/v1/bookings/{booking_id}/refunds"
ONLY_MODEL = ("INV-12", "GET /api/v1/bookings/{booking_id}")  # no query to inject; its id is a path param


def test_a_live_model_adds_checks_beside_the_rules_and_its_answer_can_be_replayed(rig, tmp_path):
    orch, deploy, human, _ = rig
    orch.llm = FakeLive()
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def fix():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"
    tickets = orch.tickets.all()
    assert sorted(base_id(t["invariant_id"]) for t in tickets) == sorted(base_id(i) for i in FIRST_TICKETS)
    # asked once per shape of the API, not once per deploy
    assert [p for i, p in enumerate(orch.llm.asked) if p in orch.llm.asked[:i]] == []
    assert orch.rs.data["llm"]["mode"] == "live" and orch.rs.data["llm"]["model"] == "fake-1"
    only = "@".join(ONLY_MODEL)
    assert orch.rs.data["llm"]["compared"]["only_model"] == [only]
    source = {i["id"]: (i["source"], i["low_confidence"]) for i in orch.rs.data["invariants"]}
    assert source[f"INV-01@POST {REFUNDS}"] == ("live", False)
    assert source[only] == ("live", True)  # no rule backs it, so it waited for its own decision
    assert not [i for i in source if "made/up" in i]
    # the model's endpoint has no query to inject, but its id is a path parameter the check tests; the
    # booking read holds, so the idea is rejected. A wrong idea costs a check, never a false finding.
    assert orch.checks[only]["status"] == "rejected"

    saved = json.loads((orch.cfg.out_dir / "llm" / "propose_invariants-v1.0.0.json").read_text())
    assert saved["source"].startswith("recorded from a live call to a test double on 20")
    (tmp_path / "rec").mkdir()
    (tmp_path / "rec" / "propose_invariants.json").write_text(json.dumps(saved))
    replay = RecordedLLM(tmp_path / "rec")
    again = propose_invariants(replay, orch.recon.amap.to_dict())
    assert {i.id for i in again.accepted} == {f"INV-01@POST {REFUNDS}", only}
    assert set(again.sources.values()) == {"replay"}  # a replay of a live answer is still a replay


def test_a_model_that_fails_and_a_target_that_restarts_do_not_end_the_run(rig, monkeypatch):
    """On the second deploy the model is down, and the target does not answer for a moment while it is being
    replaced. The run waits, keeps the earlier decisions without asking again, and closes the tickets."""
    orch, deploy, human, _ = rig

    class Flaky(RecordedLLM):
        calls = 0

        def complete_json(self, *args, **kwargs):
            self.calls += 1
            if self.calls > 1:
                raise LLMError("HTTP 529")
            return super().complete_json(*args, **kwargs)

    orch.llm = Flaky(orch.cfg.recordings_dir)
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    down, real = threading.Event(), watcher.version

    def version(client, *_):
        if down.is_set():
            raise Inconclusive("connection refused")
        return real(client)

    monkeypatch.setattr(watcher, "version", version)

    def replace():
        while orch.state != "MONITORING":
            time.sleep(0.05)
        down.set()
        while "not answering" not in orch.rs.data["events"][-1]["msg"]:
            time.sleep(0.02)
        deploy("v1.1.0", "fixed", False)
        down.clear()

    threading.Thread(target=replace, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"
    msgs = [e["msg"] for e in orch.rs.data["events"]]
    assert any("answers again (v1.1.0)" in m for m in msgs)
    assert any("could not be used (HTTP 529)" in m and "8 proposals from earlier" in m for m in msgs)
    assert sorted(t["invariant_id"] for t in orch.tickets.all()) == FIRST_TICKETS
    assert all(t["status"] == "Resolved" for t in orch.tickets.all())
    book = _audit(orch, "rulebook")
    assert book[1]["new"] == 0 and book[1]["carried"] == book[0]["new"]  # nobody was asked again
    assert orch.rs.data["llm"]["mode"] == "rules" and orch.rs.data["llm"]["error"] == "HTTP 529"


def test_waiting_for_the_target_ends_with_the_time_limit_and_never_hides_a_policy_refusal(rig, monkeypatch):
    orch, _, _, _ = rig
    orch.cfg.monitor_timeout_s, orch.cfg.poll_s = 0.3, 0.05

    def refuse(exc):
        def version(client, *_):
            raise exc
        return version

    monkeypatch.setattr(watcher, "version", refuse(Inconclusive("connection refused")))
    assert orch.run() == "timeout" and "did not answer for" in orch.rs.data["events"][-1]["msg"]
    monkeypatch.setattr(watcher, "version", refuse(Blocked("out of scope")))
    with pytest.raises(Blocked):
        orch.run()


def test_the_kill_switch_still_stops_a_run_that_waits_for_the_target(rig, monkeypatch):
    orch, _, _, _ = rig
    orch.cfg.monitor_timeout_s = 0

    def version(client, *_):
        orch.gw.killswitch.check()
        raise Inconclusive("connection refused")

    def press():
        while "not answering" not in (orch.rs.data["events"] or [{"msg": ""}])[-1]["msg"]:
            time.sleep(0.02)
        orch.gw.killswitch.engage("test: stop", by="alice")
        while orch.state != "PAUSED_SAFETY":
            time.sleep(0.02)
        orch.stop("test: done")

    monkeypatch.setattr(watcher, "version", version)
    threading.Thread(target=press, daemon=True).start()
    assert orch.run() == "paused" and orch.state == "PAUSED_SAFETY"


def _audit(orch, event):
    return [json.loads(x)["data"] for x in orch.gw.audit.path.read_text().splitlines()
            if json.loads(x)["event"] == event]


def _restarted(orch):
    """A new process on the same out/: a fresh Orchestrator that only has the files to go on."""
    return Orchestrator(orch.cfg, orch.gw, RecordedLLM(orch.cfg.recordings_dir))


def test_a_restart_carries_on_without_redoing_or_reasking(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    stop_after(orch, 1)
    assert orch.run() == "stopped"
    before = {t["id"]: len(t["history"]) for t in orch.tickets.all()}
    assert len(before) == len(FIRST_TICKETS) and len(_audit(orch, "rulebook")) == 1

    again = _restarted(orch)
    assert again.cycles == 1 and again.processed == orch.processed and again.checks == orch.checks
    assert any("restarted: resuming after v1.0.0" in e["msg"] for e in again.rs.data["events"])

    def fix_once_watching():
        while again.state != "MONITORING":
            time.sleep(0.02)
        deploy("v1.1.0", "fixed", False)

    threading.Thread(target=fix_once_watching, daemon=True).start()
    stop_after(again, 2)
    assert again.run() == "stopped"
    msgs = [e["msg"] for e in again.rs.data["events"]]
    assert any("v1.0.0 was already processed before the restart" in m for m in msgs)
    # v1.0.0 was not mapped, proposed or checked again: one rulebook update per deploy, and the
    # second carried every decision, so nobody was asked again
    book = _audit(again, "rulebook")
    assert [b["new"] for b in book] == [book[0]["new"], 0] and book[1]["carried"] == book[0]["new"]
    tickets = again.tickets.all()
    assert {t["id"] for t in tickets} == set(before)
    assert all(t["status"] == "Resolved" and [h["event"] for h in t["history"]] == resolved_by_retest(t)
               for t in tickets)  # was ["opened", "resolved"]: nothing was filed or retested twice
    assert again.sweeps == {"v1.1.0": []} and set(again.rs.data["milestones"]) == {"v1.0.0", "v1.1.0"}
    assert again.events.stats() == {"duplicates": 0, "processed": 2}


def test_a_deploy_interrupted_by_a_crash_is_redone_after_the_restart(rig, monkeypatch):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def crash(skip):
        raise RuntimeError("process died mid-cycle")

    monkeypatch.setattr(orch, "_retest", crash)  # after the new checks, before the cycle finishes
    with pytest.raises(RuntimeError, match="died"):
        orch.run()
    assert not orch.checkpoint.exists() and orch.events.stats() == {"duplicates": 0, "processing": 1}
    first = {t["id"] for t in orch.tickets.all()}
    assert len(first) == len(FIRST_TICKETS)

    again = _restarted(orch)
    assert again.processed is None and again.cycles == 0
    stop_after(again, 1)
    assert again.run() == "stopped"
    tickets = again.tickets.all()
    assert {t["id"] for t in tickets} == first  # found again, not filed twice
    assert all(t["status"] in ("Needs Review", "Ticketed") and t["history"][0]["event"] == "new"
               and t["history"][-1]["event"] == "seen again" for t in tickets)  # was "Open" and "opened"
    assert again.events.stats() == {"duplicates": 1, "processed": 1}  # the redone cycle's poll event
    assert again.checkpoint.exists() and again.processed.version == "v1.0.0"


def test_a_signed_deploy_event_wakes_the_watcher_before_the_next_poll(rig):
    from preflight.orchestrator.events import EventLog

    orch, deploy, human, stop = rig
    orch.cfg.poll_s = 30  # without the event the change would not be seen for 30 s
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    seen = {}

    def ship():
        while orch.state != "MONITORING":
            time.sleep(0.02)
        time.sleep(0.3)  # the watcher is asleep in its 30 s nap
        deploy("v1.1.0", "fixed", False)
        seen["sent"] = time.time()
        EventLog(orch.cfg.out_dir / "events.json").add(
            deploy_id="ci-1101", version="v1.1.0", source="webhook", changed_areas=["invoices"])

    threading.Thread(target=ship, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"
    detected = orch.rs.data["milestones"]["v1.1.0"]["detected"]
    print(f"deploy event -> detected: {detected - seen['sent']:.3f} s")
    assert detected - seen["sent"] < 1.5, f"took {detected - seen['sent']:.2f} s to notice the deploy"
    notes = _audit(orch, "agent_action")
    assert any(n.get("action") == "deploy_event" and n["changed_areas"] == ["invoices"] for n in notes)


def test_a_rollback_to_a_vulnerable_build_reopens_its_tickets(rig):
    orch, deploy, human, stop = rig
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()

    def ship():
        for n, (version, mode) in enumerate([("v1.1.0", "fixed"), ("v1.0.0", "vulnerable")], start=1):
            while not (orch.cycles >= n and orch.state == "MONITORING"):
                time.sleep(0.02)
            deploy(version, mode, False)

    threading.Thread(target=ship, daemon=True).start()
    stop_after(orch, 3)
    assert orch.run() == "stopped"
    tickets = orch.tickets.all()
    assert tickets and all(t["status"] == "Reopened" for t in tickets)
    # the rollback is its own deploy event, not a duplicate of the first v1.0.0
    assert orch.events.stats() == {"duplicates": 0, "processed": 3}


def _wait_for(pred, what, timeout=90):  # a wait for setup, not a speed test: a busy computer may be slow
    end = time.monotonic() + timeout
    while not pred():
        assert time.monotonic() < end, f"timed out waiting for {what}"
        time.sleep(0.05)


def test_signals_without_a_new_version_banner_host_errors_and_a_route_only_traffic_shows(rig):
    import os

    import yaml

    from preflight.orchestrator.signals import LogTail

    orch, deploy, human, stop = rig
    out = orch.cfg.out_dir
    inv = yaml.safe_load((ROOT / "target" / "service_inventory.yaml").read_text())
    orch.cfg.service_inventory = out.parent / "inventory.yaml"
    orch.cfg.service_inventory.write_text(yaml.safe_dump(inv))
    orch.cfg.error_log = out.parent / "errors.jsonl"
    orch.cfg.error_log.write_text("")
    orch.errors = LogTail(orch.cfg.error_log)
    deploy("v1.0.0", "vulnerable", True)
    threading.Thread(target=human, daemon=True).start()
    msgs = lambda: [e["msg"] for e in orch.rs.data["events"]]  # noqa: E731

    def operate():
        _wait_for(lambda: orch.cycles >= 1 and orch.state == "MONITORING", "the first deploy")
        deploy("v1.0.0", "vulnerable", False, features=["ui_banner"])  # text only
        _wait_for(lambda: any("nothing new to test" in m for m in msgs()), "the banner to be skipped")
        inv["dns"].append({"name": "beta.waypoint.test", "type": "A", "value": "203.0.113.25",
                           "service": "waypoint-api"})
        orch.cfg.service_inventory.write_text(yaml.safe_dump(inv))
        os.utime(orch.cfg.service_inventory, (time.time() + 5, time.time() + 5))
        _wait_for(lambda: any("new host" in m for m in msgs()), "the new host to be flagged")
        with orch.cfg.error_log.open("a") as fh:
            for i in range(3):
                fh.write(json.dumps({"ts": "2026-12-20T10:00:00Z", "method": "GET",
                                     "path": f"/api/v1/invoices/INV-{i}", "status": 500}) + "\n")
        # the mobile app's endpoint ships with no version bump and no web bundle change
        deploy("v1.0.0", "vulnerable", False, features=["ui_banner", "booking_documents_api"])
        time.sleep(0.5)
        assert orch.cycles == 1  # nothing the watcher polls has changed
        line = json.dumps({"ts": "2026-12-20T10:01:00Z", "method": "GET",
                           "path": "/api/v1/bookings/BK-2001/documents", "status": 200, "source": "mobile"})
        for log in (orch.cfg.logs_30d, orch.cfg.logs_90d):
            with log.open("a") as fh:
                fh.write("\n" + line + "\n" + '{"method": "GET", "path": "/half-writ')  # a torn last line

    threading.Thread(target=operate, daemon=True).start()
    stop_after(orch, 2)
    assert orch.run() == "stopped"

    assert [(e["source"], e["state"]) for e in orch.events.all()] == [
        ("poll", "processed"), ("bundle", "processed"), ("access_log", "processed")]
    graph = json.loads((out / "knowledge_graph.json").read_text())
    last = graph["deployments"][-1]
    assert [d["version"] for d in graph["deployments"]] == ["v1.0.0", "v1.0.0"]
    assert last["trigger"].startswith("access log: new route GET /api/v1/bookings/{booking_id}/documents")
    assert (last["added"], last["removed"], last["changed"], last["rollback"]) == (
        ["endpoint:GET /api/v1/bookings/{booking_id}/documents"], [], [], False)
    docs = next(t for t in orch.tickets.all() if t["invariant_id"] == DOCS)
    assert docs["status"] in ("Needs Review", "Ticketed") and docs["opened_on_version"] == "v1.0.0"  # S29
    # only the new route was checked as new; nothing else ran again as new
    i = max(n for n, m in enumerate(msgs()) if m.startswith("access log: new route"))
    new_checks = [m for m in msgs()[i:] if m.startswith("INV-") and "normal flow" in m]
    assert new_checks and all("documents" in m for m in new_checks)
    assert any("5xx spike since the last deploy on GET /api/v1/invoices/{invoice_id}" in m for m in msgs())
    listed = {h["host"]: h["status"] for h in json.loads((out / "inventory.json").read_text())["hosts"]}
    assert listed["beta.waypoint.test"].startswith("found, not tested")  # also in the inventory report
    flagged = [a for a in _audit(orch, "agent_action") if a.get("action") == "new_host_flagged"]
    assert flagged == [{"action": "new_host_flagged", "hosts": ["beta.waypoint.test"], "tested": False}]
    lines = orch.gw.audit.path.read_text().splitlines()  # never contacted: only the flag names it
    assert [ln for ln in lines if "beta.waypoint.test" in ln and '"new_host_flagged"' not in ln] == []
