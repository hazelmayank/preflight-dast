"""The synthetic app under other route names (``target/dialects.py``) and the benchmark that uses it."""

import json
import re

import pytest
from fastapi.testclient import TestClient

from bench.twin import DEVELOPMENT, line, under_our_names
from target import dialects, gen_data
from target.app import app as original
from target.store import DEPLOY_TOKEN


@pytest.fixture(params=["prefix", "synonyms"])
def dialect(request):
    return dialects.load(request.param)


@pytest.fixture
def web(dialect):
    client = TestClient(dialects.Renamed(original, dialect))
    client.post("/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN},
                json={"version": "v1", "mode": "vulnerable", "reset": True, "patched": [], "features": []})
    return client


def test_every_route_has_one_new_name_and_finds_its_way_back(dialect):
    for key, new in dialect.routes.items():
        method, old = key.split(" ", 1)
        path = re.sub(r"\{[^}]+\}", "X1", old)
        assert dialect.new(method, path) == re.sub(r"\{[^}]+\}", "X1", new)
        assert dialect.old(method, dialect.new(method, path) + "?a=1") == path + "?a=1"
        assert not new.startswith("/api/")


def test_the_renamed_app_answers_on_the_new_names_only(web, dialect):
    login = {"email": "admin@acme.test", "password": gen_data.PASSWORD}
    assert web.post("/api/v1/auth/login", json=login).status_code == 404
    signed = web.post(dialect.new("POST", "/api/v1/auth/login"), json=login)
    assert signed.status_code == 200
    head = {"Authorization": f"Bearer {signed.json()['token']}"}
    assert web.get("/api/v1/me", headers=head).status_code == 404
    assert web.get(dialect.new("GET", "/api/v1/me"), headers=head).json()["email"] == login["email"]
    offers = web.get(dialect.new("GET", "/api/v1/search") + "?city=GOI", headers=head)
    assert offers.status_code == 200  # the query string goes along
    assert web.get("/_version").json()["version"] == "v1"  # the harness keeps its names


def test_the_front_end_calls_the_new_names_and_gives_nothing_away(web, dialect):
    js = web.get("/static/app.js").text
    called = set(re.findall(r"/rest/v\d/[\w./${}-]+", js))
    assert "/api/v1" not in js and len(called) > 20
    assert not re.findall(r"export const (?!f\d+ )\w+ = \(", js)  # a function name would say what it calls
    if dialect.name == "synonyms":
        words = " ".join(re.sub(r"\$\{\w+\}", "", p) for p in called)
        assert not re.search(r"refund|booking|logout|invoice", words)


def test_the_fixtures_are_translated_with_their_methods():
    d = dialects.load("synonyms")
    given = {"routes": [{"method": "post", "path": "/api/v1/bookings/{bid}/pay", "name": "pay"}],
             "paths": {"/api/v1/bookings/{id}": {"get": {}}}, "url": "http://127.0.0.1:8000/api/v1/me?x=1",
             "seen": ["GET /api/v1/wallet", "a sentence about /api/v1/me", 3], "path_prefixes": ["/api/v1/"]}
    assert dialects.translate(d, given) == {
        "routes": [{"method": "post", "path": "/rest/v1/reservations/{bid}/settle", "name": "pay"}],
        "paths": {"/rest/v1/reservations/{id}": {"get": {}}}, "url": "http://127.0.0.1:8000/rest/v1/whoami?x=1",
        "seen": ["GET /rest/v1/funds", "a sentence about /api/v1/me", 3], "path_prefixes": ["/rest/v1/"]}


@pytest.mark.parametrize("routes, says", [
    ({"GET /nothing": "/x"}, "not routes of the app"),
    ({"GET /api/v1/me": "/_version"}, "not a route"),
    ({"GET /api/v1/me": "no slash"}, "not a route"),
    ({"GET /api/v1/bookings/{bid}": "/x"}, "needs the parameters"),
    ({"GET /api/v1/me": "/api/v1/wallet"}, "would both be"),
])
def test_a_held_out_dialect_that_cannot_work_is_refused(tmp_path, routes, says):
    path = tmp_path / "heldout.json"
    path.write_text(json.dumps(routes), encoding="utf-8")
    with pytest.raises(ValueError, match=says):
        dialects.load(str(path))


def test_tickets_are_compared_with_the_ground_truth_on_the_original_route():
    proof = [{"method": "POST", "path": "/rest/v1/reservations/BK-1/credit-notes?a=1"},
             {"method": "GET", "path": "/unknown"}]
    ticket = {"kind": "refund_bound", "evidence": {"proof": proof}}
    back = under_our_names(dialects.load("synonyms"), ticket)
    assert [x["path"] for x in back["evidence"]["proof"]] == ["/api/v1/bookings/BK-1/refunds?a=1", "/unknown"]
    assert "reservations" in ticket["evidence"]["proof"][0]["path"]  # the ticket itself is not changed


def test_the_summary_line_says_what_was_missed():
    text = line({"dialect": "x", "seeded_found": ["S01"], "seeded_missed": ["S02"], "findings": 3,
                 "findings_through_the_model": 1,
                 "resolved": 3, "false_positives_fixed_build": 0, "tickets_without_a_planted_bug": [],
                 "seconds": 60, "safety": {"out_of_scope_sent": 0}})
    assert "1/2 planted bugs (missed S02)" in text and "0 false positives" in text
    assert DEVELOPMENT == ("own", "prefix", "synonyms")
