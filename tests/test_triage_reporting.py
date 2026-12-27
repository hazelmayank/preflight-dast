import time
from typing import get_args

import pytest

from preflight.discovery.invariant_schema import CheckPlan, InvariantKind
from preflight.execution.verifier import Finding
from preflight.reporting.tickets import TicketStore
from preflight.triage.triage import _load, dedupe, impact_text, owner_for, severity, title_text, triage


def finding(kind="refund_bound", inv="INV-01", endpoint="/api/v1/bookings/{booking_id}/refunds",
            method="POST", t=None, **impact):
    ev = {"label": "variation", "actor": "a", "method": method, "path": "/x", "url": "http://127.0.0.1:8000/x",
          "status": 200, "request_body": {"amount": 2}, "approval_id": None, "response": "{}"}
    return Finding(inv, kind, method, endpoint, [ev, ev], [ev], 2, impact, "curl -s -X POST 'u'",
                   detected_at=t or time.time())


def test_severity_by_business_impact():
    assert severity(finding(money_delta_inr=20000))[0] == "critical"
    assert severity(finding("price_integrity", "INV-04", money_delta_inr=20000))[0] == "critical"
    assert severity(finding("price_integrity", "INV-04", money_delta_inr=100))[0] == "high"
    assert severity(finding("tenant_isolation_read", cross_tenant=True))[0] == "high"
    exposed = finding("no_sensitive_exposure", data_exposure=True, fields=["customer.dob"])
    assert severity(exposed)[0] == "medium"
    sev, why = severity(finding("no_sensitive_exposure", data_exposure=True, fields=["jwt_secret"]))
    assert sev == "high" and any("secrets" in w for w in why)


def test_impact_text_labels_assumptions():
    t = impact_text(finding(money_delta_inr=5000))
    assert "5,000" in t and "assumption" in t


@pytest.mark.parametrize("kind", get_args(InvariantKind))
def test_every_kind_says_what_is_wrong_and_what_it_costs(kind):
    f = finding(kind, "INV-00")  # nothing measured: the text must stand without any facts
    harm = _load("severity.yaml")["impact"][kind]["harm"]
    assert impact_text(f) == harm and len(harm) > 40
    title = title_text(f)
    assert title.endswith(": POST /api/v1/bookings/{booking_id}/refunds") and title.count("/api/v1/") == 1
    assert kind not in title and "INV-" not in title


def test_no_impact_text_is_left_over_for_a_kind_that_does_not_exist():
    cfg = _load("severity.yaml")
    assert set(cfg["impact"]) == set(cfg["base"]) == set(get_args(InvariantKind))


def test_the_impact_names_what_was_proven():
    f = finding("recovery_binding", "INV-09", variations=["reused_token", "swapped_account"])
    assert impact_text(f).endswith("proven here: reused token, swapped account")
    assert "proven here" not in impact_text(finding("account_takeover", "INV-30", variations=["takeover"]))
    f = finding("valid_transitions", "INV-06", skipped_steps=["/api/v1/bookings/{booking_id}/pay"])
    assert "without POST /api/v1/bookings/{booking_id}/pay" in impact_text(f)


def test_a_named_cause_has_its_own_title():
    f = finding("no_sensitive_exposure", "INV-08", endpoint="/internal/debug/config", method="GET")
    f.cause = "internal-route"
    assert title_text(f) == "Internal route open without a login: GET /internal/debug/config"


def test_owner_lookup():
    assert owner_for("/api/v1/bookings/{booking_id}/refunds")["team"] == "payments-team"
    assert owner_for("/api/v1/admin/tenants/{tenant_id}/users")["team"] == "identity-and-access"
    assert owner_for("/internal/debug/config")["team"] == "platform-sre"
    assert owner_for("/api/v1/bookings/{booking_id}")["team"] == "bookings-team"
    assert owner_for("/something/else")["team"] == "platform-engineering"


def test_dedupe_keeps_earliest_per_key():
    a, b = finding(t=1.0), finding(t=2.0)
    c = finding("no_double_refund", "INV-05", t=3.0)
    out = dedupe([b, a, c])
    assert len(out) == 2 and out[0].detected_at == 1.0


def _plan():
    return CheckPlan(invariant_id="INV-01", check="refund_bound", method="POST",
                     endpoint="/api/v1/bookings/{booking_id}/refunds")


def test_ticket_contents_dedupe_and_history(tmp_path):
    store = TicketStore(tmp_path)
    tri = triage([finding(money_delta_inr=20000)])[0]
    t = store.file(tri, _plan(), "v1.0.0", 12.3)
    # critical: it waits for a named human before it is ticketed (Issue 9 review gate; was "Open")
    assert t["id"] == "FIND-INV-01" and t["status"] == "Needs Review" and t["severity"] == "critical"
    for key in ("owner", "evidence", "curl", "suggested_fix", "impact", "history", "plan"):
        assert t[key]
    again = store.file(tri, _plan(), "v1.0.0", 5.0)  # same finding: no second ticket
    assert len(store.all()) == 1 and again["history"][-1]["event"] == "seen again"
    store.add_history("FIND-INV-01", "resolved", "ok", status="Resolved")
    assert store.open_tickets() == []
    md = (tmp_path / "tickets" / "FIND-INV-01.md").read_text()
    assert "Suggested fix" in md and "History" in md and "payments-team" in md
    with pytest.raises(KeyError):
        store.get("nope")


def test_a_route_with_another_name_goes_to_the_team_of_the_route_it_stands_for():
    path = "/rest/v1/reservations/{reservation_id}/credit-notes"
    f = finding(endpoint=path)
    assert triage([f])[0].owner["confidence"] == "low"
    reads = {f"POST {path}": "/api/v1/bookings/{booking_id}/refunds"}
    got = triage([f], reads=reads)[0]
    assert (got.owner["team"], got.owner["confidence"]) == ("payments-team", "high")
    assert got.finding.endpoint == path and path in got.dedupe_key  # the ticket names the real route
    f = finding("unsigned_webhook", "INV-14", endpoint="/callbacks/vendor")
    tri = triage([f], reads={"POST /callbacks/vendor": "/webhooks/supplier"})[0]
    assert "touches the supplier integration" in tri.severity_reasons
