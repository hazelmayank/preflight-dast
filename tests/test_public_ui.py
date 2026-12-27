"""The hosted demo is public, so nothing on it may take a decision."""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from deploy.public_ui import app
from preflight.safety.approval import ApprovalQueue

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def public(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    monkeypatch.setenv("PREFLIGHT_HOOK_SECRET", "s")
    return TestClient(app), tmp_path


def test_the_page_and_the_state_are_served_and_labelled(public):
    client, _ = public
    page = client.get("/")
    assert page.status_code == 200 and "Preflight control room" in page.text
    for label in ("Recorded demo run, read-only", "not a live model", "demo-operator"):
        assert label in page.text
    assert client.get("/api/state").status_code == 200
    assert client.head("/").status_code == 200


# No Origin header is what curl sends, and the control room itself lets that through.
@pytest.mark.parametrize("headers", [{}, {"Origin": "http://127.0.0.1:8001", "Host": "127.0.0.1:8001"}])
def test_no_visitor_can_decide_or_stop_anything(public, headers):
    client, out = public
    queue = ApprovalQueue(out / "approvals.json")
    rec = queue.request("refund", "POST", "http://127.0.0.1:8000/x", "fp", "agent", "t")
    for path in (f"/api/approvals/{rec['id']}/approve", f"/api/approvals/{rec['id']}/deny",
                 "/api/plan-approvals/x/approve", "/api/invariants/confirm", "/api/invariants/INV-08/reject",
                 "/api/findings/x/confirm", "/api/findings/x/accept-risk", "/api/kill",
                 "/api/hooks/deploy", "/"):
        r = client.post(path, json={"by": "mallory", "reason": "r"}, headers=headers)
        assert r.status_code == 403 and "read-only" in r.json()["detail"], path
    for method in ("PUT", "PATCH", "DELETE", "OPTIONS"):
        assert client.request(method, "/api/kill", headers=headers).status_code == 403
    assert not queue.is_approved(rec["id"], "fp") and len(queue.pending()) == 1
    assert not (out / "KILL").exists() and not (out / "events.json").exists()


def test_the_blueprint_deploys_the_read_only_app():
    service, = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))["services"]
    dockerfile = (ROOT / service["dockerfilePath"]).read_text(encoding="utf-8")
    command = dockerfile.strip().splitlines()[-1]
    assert command.startswith("CMD") and "deploy.public_ui:app" in command
    assert "envVars" not in service
