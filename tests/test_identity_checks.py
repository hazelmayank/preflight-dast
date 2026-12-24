"""INV-09 to INV-11 against the live synthetic target, through the real gateway.

Every variation must be proven on the vulnerable build and hold on the fixed build. Setup failures must end
as *inconclusive* with a reason, never as *clean*. No reset token, cookie or session may reach the evidence.
"""

import json
import re
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from preflight.discovery.invariant_schema import VARIATIONS
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.execution.client import ApiClient, Exchange, Inconclusive
from preflight.execution.flow import Flow
from preflight.execution.identity_checks import (
    inv09_recovery_binding,
    inv11_session_revocation,
)
from preflight.execution.oracle import Account, CheckContext, Trial
from preflight.execution.verifier import verify
from preflight.identity.personas import IdentityBench, PersonaFile
from preflight.llm import RecordedLLM
from preflight.planning.planner import plan_checks
from preflight.recon.har_parser import load_steps
from preflight.safety.gateway import Gateway
from target import gen_data
from target.app import app
from target.store import DEPLOY_TOKEN, PASSWORD

REC = Path(__file__).resolve().parent.parent / "demo" / "recordings"
IDENTITY = {"INV-09": "recovery_binding", "INV-10": "identity_change_proof", "INV-11": "session_revocation"}


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    d = tmp_path_factory.mktemp("idlive")
    from tests.conftest import SAFETY, free_port

    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = (SAFETY / name).read_text()
        text = re.sub(r"- 8000", f"- {port}", text).replace("requests_per_second: 5",
                                                            "requests_per_second: 500")
        text = text.replace("burst: 10", "burst: 500")
        (d / name).write_text(text)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    yield d, f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(timeout=5)


def deploy(base, mode):
    r = httpx.post(base + "/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                   json={"version": "t", "mode": mode, "reset": True})
    assert r.status_code == 200


def bench() -> IdentityBench:
    return IdentityBench(PersonaFile.model_validate(gen_data.personas()))


@pytest.fixture
def harness(live, api_map_dict, tmp_path):
    """Gateway, context and confirmed plans. ``decide`` sets what the stand-in operator answers."""
    d, base = live
    gw = Gateway(out_dir=tmp_path / "out", scope_path=d / "scope.yaml", limits_path=d / "limits.yaml",
                 reserved_path=d / "reserved_actions.yaml")
    stop, decide = threading.Event(), {"approve": True}

    def operator():  # stands in for the human who decides reserved actions
        while not stop.is_set():
            for rec in gw.approvals.pending():
                if decide["approve"]:
                    gw.approvals.approve(rec["id"], "test-operator")
                else:
                    gw.approvals.deny(rec["id"], "test-operator")
            time.sleep(0.02)

    threading.Thread(target=operator, daemon=True).start()
    client = ApiClient(gw, base, approval_wait_s=20)
    accounts = [Account(f"{t}_{r}", t, r, f"{e}@{t}.test", PASSWORD)
                for t in ("acme", "beta") for r, e in
                (("admin", "admin"), ("agent", "agent"), ("sub_agent", "sub"))]
    ctx = CheckContext(client, Flow(client, load_steps(d / "j.har")), accounts, api_map_dict,
                       identity=bench())
    book = Rulebook(tmp_path / "rb.json")
    llm = RecordedLLM(REC)
    book.propose(propose_invariants(llm, api_map_dict))
    book.confirm_invariants("alice")
    for inv in book.awaiting_confirmation():
        book.confirm_low_confidence(inv, "alice")
    plans = {p.invariant_id: p for p in plan_checks(llm, book.confirmed()).plans}
    yield base, ctx, plans, gw, decide
    stop.set()
    gw.close()


def _no_secrets(blob: str, gw: Gateway) -> None:
    assert "Bearer eyJ" not in blob
    secret_value = r'"(token|csrf_token|new_password|password)"\s*:\s*"(?!<redacted>|\[REDACTED\]|\*)[^"]{6,}'
    assert not re.search(secret_value, blob)
    # every persona password and mailbox key the run used must be absent
    for v in PersonaFile.model_validate(gen_data.personas()).victims[:20]:
        assert v.password not in blob and v.mailbox.key not in blob


@pytest.mark.parametrize("inv", sorted(IDENTITY))
def test_every_variation_is_proven_on_the_vulnerable_build(harness, inv):
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    v = verify(ctx, plans[inv])
    assert v.status == "finding", (inv, v.status, v.reason, v.variations)
    f = v.finding
    assert sorted(f.variations) == sorted(VARIATIONS[IDENTITY[inv]])
    assert f.reproduced == 2 and f.control and f.proof
    assert f.simulated, "the ticket must say which part of the attack was simulated"
    _no_secrets(json.dumps(f.to_dict()), gw)


@pytest.mark.parametrize("inv", sorted(IDENTITY))
def test_every_variation_holds_on_the_fixed_build(harness, inv):
    base, ctx, plans, gw, _ = harness
    deploy(base, "fixed")
    v = verify(ctx, plans[inv])
    assert v.status == "clean", (inv, v.status, v.reason, v.variations)
    assert set(v.variations) == set(VARIATIONS[IDENTITY[inv]])
    assert set(v.variations.values()) == {"clean"}


def test_takeover_is_proven_for_the_swapped_reset_token(harness):
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    v = verify(ctx, plans["INV-09"])
    assert v.finding.impact.get("account_takeover") is True


def test_ato_chain_copied_session_to_attacker_login(harness):
    """Copied session -> email change without proof -> reset from the attacker's inbox -> attacker login."""
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    v = verify(ctx, plans["INV-10"])
    assert "no_fresh_proof" in v.finding.variations
    assert v.finding.impact.get("account_takeover") is True
    labels = " ".join(e["label"] for e in v.finding.proof)
    for step in ("copied session changes the email", "resets the victim's password",
                 "attacker logs in as the victim"):
        assert step in labels


def test_ato_chain_is_blocked_on_the_fixed_build(harness):
    base, ctx, plans, gw, _ = harness
    deploy(base, "fixed")
    ctx.trial = Trial(1, "no_fresh_proof")
    from preflight.execution.identity_checks import inv10_identity_change

    r = inv10_identity_change(ctx, plans["INV-10"], with_control=True)
    assert r.control_ok and not r.violated and not r.takeover


def test_cookie_that_works_before_revocation_is_never_a_finding(harness):
    base, ctx, plans, gw, _ = harness
    deploy(base, "fixed")
    ctx.trial = Trial(1, "after_logout")
    r = inv11_session_revocation(ctx, plans["INV-11"], with_control=True)
    assert r.control_ok and not r.violated
    assert any("cookie works while the session is valid" in e.label for e in r.control)


def test_a_denied_approval_is_inconclusive_not_clean(harness):
    base, ctx, plans, gw, decide = harness
    deploy(base, "vulnerable")
    decide["approve"] = False
    v = verify(ctx, plans["INV-09"])
    assert v.status == "inconclusive", (v.status, v.reason)


def test_no_personas_is_inconclusive(harness):
    base, ctx, plans, gw, _ = harness
    ctx.identity = None
    ctx.trial = Trial(1, "swapped_account")
    with pytest.raises(Inconclusive, match="personas"):
        inv09_recovery_binding(ctx, plans["INV-09"], with_control=True)


def test_missing_endpoint_role_is_inconclusive(harness):
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    plan = plans["INV-10"].model_copy(update={"params": {k: v for k, v in plans["INV-10"].params.items()
                                                         if k != "step_up"}})
    ctx.trial = Trial(1, "no_fresh_proof")
    from preflight.execution.identity_checks import inv10_identity_change

    with pytest.raises(Inconclusive, match="step_up"):
        inv10_identity_change(ctx, plan, with_control=True)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_throttling_or_server_errors_are_inconclusive(harness, monkeypatch, status):
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    real = ctx.client.call

    def flaky(method, path, **kw):
        ex = real(method, path, **kw)
        if "reset" in path:
            return Exchange(ex.label, ex.actor, method, path, ex.url, status, {}, raw="{}")
        return ex

    monkeypatch.setattr(ctx.client, "call", flaky)
    v = verify(ctx, plans["INV-09"])
    assert v.status == "inconclusive"
    assert str(status) in v.reason


def test_victims_are_never_reused_within_a_run(harness):
    base, ctx, plans, gw, _ = harness
    deploy(base, "vulnerable")
    before = ctx.identity.left
    verify(ctx, plans["INV-11"])
    used = before - ctx.identity.left
    assert used >= 2 * len(VARIATIONS["session_revocation"])
