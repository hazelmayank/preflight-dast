import threading

import pytest

from preflight.safety.approval import ApprovalQueue, ReservedActions, require_human


def test_reserved_matching(policy):
    r = ReservedActions.from_file(policy / "reserved_actions.yaml")
    assert r.match("POST", "/api/v1/bookings/BK-1/pay") == "payment"
    assert r.match("POST", "/api/v1/bookings/BK-1/cancel") == "cancellation"
    assert r.match("POST", "/api/v1/bookings/BK-1/refunds") == "refund"
    assert r.match("PATCH", "/api/v1/users/u2") == "role_change"
    assert r.match("POST", "/webhooks/supplier") == "supplier_callback"
    assert r.match("GET", "/api/v1/bookings/BK-1/pay") is None
    assert r.match("GET", "/api/v1/search") is None
    assert r.match("POST", "/api/v1/holds") is None


# The same actions under names this app does not use. A route is held because nobody listed it as ordinary,
# not because someone guessed its name, so the last group must be held as well.
@pytest.mark.parametrize("method, path, rule", [
    ("POST", "/rest/v1/reservations/R-1/settle", "payment"),
    ("POST", "/rest/v1/reservations/R-1/credit-notes", "refund"),
    ("POST", "/rest/v1/reservations/R-1/void", "cancellation"),
    ("POST", "/rest/v1/funds/withdrawals", "payout"),
    ("PATCH", "/rest/v1/staff/u2", "role_change"),
    ("POST", "/callbacks/supplier", "supplier_callback"),
    ("POST", "/rest/v1/reservations/R-1/zorp", "unrecognised_change"),
    ("DELETE", "/api/v1/bookings/BK-1", "unrecognised_change"),
    ("PUT", "/api/v1/bookings", "unrecognised_change"),
    ("POST", "/api/v1/bookings/", "unrecognised_change"),
    ("POST", "/api/v1/holds/H-1/release", "unrecognised_change"),
])
def test_a_state_change_nobody_listed_waits_for_a_person(policy, method, path, rule):
    assert ReservedActions.from_file(policy / "reserved_actions.yaml").match(method, path) == rule


def test_every_state_change_of_the_synthetic_app_is_listed_one_way_or_the_other(policy):
    """The routes the policy names are the app's own: a new one is held until someone decides about it."""
    from target import gen_data

    r = ReservedActions.from_file(policy / "reserved_actions.yaml")
    held = {f"{x['method']} {x['path']}": r.match(x["method"], x["path"])
            for x in gen_data.router_dump()["routes"] if not x["path"].startswith("/_")}
    assert "unrecognised_change" not in held.values(), held
    assert {k for k, v in held.items() if v} == {
        "PATCH /api/v1/users/{uid}", "POST /api/v1/bookings/{bid}/cancel", "POST /api/v1/bookings/{bid}/pay",
        "POST /api/v1/bookings/{bid}/rebook", "POST /api/v1/bookings/{bid}/refunds",
        "POST /api/v1/wallet/payouts", "POST /webhooks/supplier", "POST /webhooks/supplier/v1"}


def test_a_policy_with_no_ordinary_list_holds_every_state_change():
    r = ReservedActions.from_raw({"reserved": [{"name": "payment", "path_regex": "/pay$"}]})
    assert r.match("POST", "/api/v1/auth/login") == "unrecognised_change"
    assert r.match("GET", "/api/v1/search") is None


@pytest.mark.parametrize("route", [
    "POST /*", "POST /", "POST", "POST bookings", "POST /bookings/", "POST //bookings", "GET /search",
    "* /bookings", "POST /bookings.*", "POST /{x}", {"path_regex": "/bookings"}, None,
])
def test_an_ordinary_route_that_says_too_much_or_too_little_is_refused(route):
    raw = {"reserved": [{"name": "payment", "path_regex": "/pay$"}], "ordinary": [route]}
    with pytest.raises(ValueError, match="ordinary"):
        ReservedActions.from_raw(raw)


def test_reserved_wins_over_ordinary():
    r = ReservedActions.from_raw({"reserved": [{"name": "payment", "path_regex": "/pay$"}],
                                  "ordinary": ["POST /pay", "DELETE /documents/*"]})
    assert r.match("POST", "/b/1/pay") == "payment"
    assert r.match("DELETE", "/customers/C1/documents/D1") is None
    assert r.match("DELETE", "/customers/C1/documents") == "unrecognised_change"


def _q(tmp_path, now=lambda: 1000.0):
    return ApprovalQueue(tmp_path / "a.json", ttl_s=100, wall_clock=now)


def test_flow_single_use_and_fingerprint_bound(tmp_path):
    q = _q(tmp_path)
    fp = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/pay", None, b"{}")
    rec = q.request("payment", "POST", "u", fp, "agent", "t")
    assert not q.is_approved(rec["id"], fp)
    assert q.request("payment", "POST", "u", fp, "agent", "t")["id"] == rec["id"]  # de-duped
    q.approve(rec["id"], "alice")
    assert q.is_approved(rec["id"], fp)
    other = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/pay", None, b'{"a":1}')
    assert not q.is_approved(rec["id"], other)
    q.consume(rec["id"])
    assert not q.is_approved(rec["id"], fp)


def test_identical_request_after_use_needs_a_new_approval(tmp_path):
    q = _q(tmp_path)
    fp = ApprovalQueue.fingerprint("POST", "http://127.0.0.1:8000/x/refunds", None, b"{}")
    first = q.request("refund", "POST", "u", fp, "agent", "")
    q.approve(first["id"], "alice")
    q.consume(first["id"])
    second = q.request("refund", "POST", "u", fp, "agent", "")
    assert second["id"] != first["id"] and second["status"] == "pending"


def test_agent_like_names_cannot_approve(tmp_path):
    q = _q(tmp_path)
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    for who in ("", "agent-1", "Preflight", "auto"):
        with pytest.raises(PermissionError):
            q.approve(rec["id"], who)


def test_approval_expires(tmp_path):
    t = [1000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.approve(rec["id"], "alice")
    t[0] += 500
    assert not q.is_approved(rec["id"], "fp")


@pytest.mark.parametrize("name", ["Alice", "Priya Shah", "alice@corp.test", "O'Brien", "demo-operator"])
def test_people_are_accepted(name):
    assert require_human(f"  {name} ") == name


@pytest.mark.parametrize("name", [
    None, 7, "", "  ", "x", "42", "a\nb", "x" * 81, "operator", "Admin", "user", "unknown",
    "claude", "ai-agent", "my bot", "ci.bot", "the-llm", "Preflight", "auto-approver", "system",
])
def test_unnamed_generic_and_agent_like_approvers_are_refused(name):
    with pytest.raises(PermissionError):
        require_human(name)


def test_only_one_of_many_parallel_claims_wins(tmp_path):
    q = _q(tmp_path)
    for _ in range(10):
        rec = q.request("refund", "POST", "u", "fp", "agent", "")
        q.approve(rec["id"], "alice")
        barrier, won = threading.Barrier(8), []

        def worker(rec=rec, barrier=barrier, won=won):
            barrier.wait()
            mine = ApprovalQueue(q.path, 100, lambda: 1000.0)  # as a separate process would
            if mine.claim(rec["id"], "fp"):
                won.append(1)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert len(won) == 1


def test_claim_needs_the_right_request_a_decision_and_time(tmp_path):
    t = [1000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    assert q.claim(rec["id"], "fp") is None  # still pending
    q.approve(rec["id"], "alice")
    assert q.claim(rec["id"], "other") is None and q.claim("apr-nope", "fp") is None
    t[0] += 101
    assert q.claim(rec["id"], "fp") is None  # expired
    t[0] = 1050.0
    assert q.claim(rec["id"], "fp")["decided_by"] == "alice"
    assert q.claim(rec["id"], "fp") is None  # used


def test_denied_request_cannot_be_claimed_or_approved_later(tmp_path):
    q = _q(tmp_path)
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.deny(rec["id"], "alice", "not now")
    assert q.claim(rec["id"], "fp") is None
    with pytest.raises(KeyError):
        q.approve(rec["id"], "alice")


def test_ui_and_cli_respect_the_configured_lifetime(tmp_path):
    """They open the queue without knowing limits from YAML, so the record carries its own expiry."""
    t = [1000.0]
    rec = _q(tmp_path, lambda: t[0]).request("refund", "POST", "u", "fp", "agent", "")  # 100 s lifetime
    t[0] += 101
    ui = ApprovalQueue(tmp_path / "a.json", wall_clock=lambda: t[0])  # default 900 s
    assert ui.pending() == []
    with pytest.raises(KeyError):
        ui.approve(rec["id"], "alice")


def test_approval_dated_in_the_future_is_not_live(tmp_path):
    t = [5000.0]
    q = _q(tmp_path, lambda: t[0])
    rec = q.request("refund", "POST", "u", "fp", "agent", "")
    q.approve(rec["id"], "alice")
    t[0] = 1000.0  # clock moved back, or the record was edited to last longer
    assert not q.is_approved(rec["id"], "fp")


def test_fingerprint_covers_every_part_of_the_request():
    base = ("POST", "http://127.0.0.1:8000/x", {"a": 1}, b"{}", {"Authorization": "Bearer one"})
    variants = [("PUT", *base[1:]), (base[0], base[1] + "y", *base[2:]), (*base[:2], {"a": 2}, *base[3:]),
                (*base[:3], b"{ }", base[4]), (*base[:4], {"Authorization": "Bearer two"}), base[:4]]
    prints = {ApprovalQueue.fingerprint(*v) for v in [base, *variants]}
    assert len(prints) == 7
    assert ApprovalQueue.fingerprint(*base[:4], {"authorization": "Bearer one"}) == \
        ApprovalQueue.fingerprint(*base)  # header names are case-insensitive
