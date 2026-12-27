"""The demo's own CI/CD and network events reach the agent the way real ones would."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from demo import run_demo
from preflight.knowledge.inventory import load_inventory
from preflight.orchestrator.events import EventLog
from preflight.orchestrator.signals import hosts
from preflight.ui.server import app

UI = "http://127.0.0.1:8001"


@pytest.fixture
def control_room(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    monkeypatch.setenv("PREFLIGHT_HOOK_SECRET", run_demo.HOOK_SECRET)
    client = TestClient(app)
    monkeypatch.setattr(httpx, "post", lambda url, content, timeout, headers: client.post(
        url.removeprefix(UI), content=content, headers=headers))
    return EventLog(tmp_path / "events.json")


def test_the_ci_webhook_is_signed_and_a_forged_one_is_refused(control_room):
    assert run_demo.ci_webhook(UI, "v9.9.9", "forged", [], secret="not-the-secret") == 401
    assert control_room.all() == []
    assert run_demo.ci_webhook(UI, "v1.2.0", "New documents.", ["documents"]) == 200
    assert [(e["source"], e["version"], e["changed_areas"]) for e in control_room.all()] == [
        ("webhook", "v1.2.0", ["documents"])]


def test_the_new_dns_record_is_one_more_host_in_a_valid_inventory(tmp_path, monkeypatch):
    copy = tmp_path / "service_inventory.yaml"
    copy.write_bytes((run_demo.ROOT / "target" / "service_inventory.yaml").read_bytes())
    monkeypatch.setattr(run_demo, "DNS_INVENTORY", copy)
    before = hosts(load_inventory(copy))
    run_demo.add_dns_record()
    assert hosts(load_inventory(copy)) - before == {run_demo.NEW_HOST}
