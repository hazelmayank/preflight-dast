"""Routes under other names: what the agent reads them as, and what rests on that reading.

The renamed routes come from ``target/dialects.py``; every expected value is the original route behind them.
"""

import json
import random
import re

import pytest
import yaml

from preflight.discovery.invariants import Proposal
from preflight.discovery.rules import propose_from_graph, settle
from preflight.execution.client import Inconclusive
from preflight.execution.identity_checks import EMAIL, RESET_CONFIRM, body, reads_as, route
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.naming import NAMING_PATH, NamingError, Reader, load_naming
from preflight.knowledge.policy import load_policy
from preflight.recon.api_map import ApiMap
from preflight.recon.har_parser import Step, add_to_map, load_steps
from preflight.recon.js_parser import add_js_to_map
from preflight.recon.logs import add_logs_to_map
from preflight.recon.profile import TargetProfile
from target import dialects, gen_data
from target.app import APP_JS

# Names that no list can hold, for a few routes; the rest keep ours.
MADE_UP = {
    "POST /api/v1/bookings/{bid}/refunds": "/api/v1/bookings/{bid}/dukit",
    "POST /api/v1/bookings/{bid}/cancel": "/api/v1/bookings/{bid}/talam",
    "GET /api/v1/bookings/{bid}": "/api/v1/pukim/{bid}",
    "POST /api/v1/auth/logout": "/api/v1/fivet/lagik",
    "PATCH /api/v1/agency/profile/email": "/api/v1/lonet/tetik",
}


def plain(path):
    return re.sub(r"\{[^}]+\}", "{}", path)


class World:
    """What the agent has about the app under one dialect: the map, the journeys and the graph."""

    def __init__(self, d, tmp, har, rows):
        self.d = d
        har = dialects.translate(d, har)
        (tmp / "j.har").write_text(json.dumps(har), encoding="utf-8")
        (tmp / "a.jsonl").write_text("\n".join(json.dumps(dialects.translate(d, r)) for r in rows),
                                     encoding="utf-8")
        profile = TargetProfile(login_path=d.new("POST", "/api/v1/auth/login"))
        self.amap, steps = ApiMap(), load_steps(tmp / "j.har", profile=profile)
        add_js_to_map(self.amap, dialects.bundle(d, APP_JS))
        add_to_map(self.amap, steps)
        add_logs_to_map(self.amap, tmp / "a.jsonl")
        self.amap.reader = Reader(self.amap, steps, load_naming(), profile.login_path)
        self.policy = load_policy()
        self.graph = build_graph(Evidence(self.amap, steps=steps), self.policy)

    def original(self, method, path):
        """The template of ours behind one of the map's routes, parameters without their names."""
        old = self.d.old(method, re.sub(r"\{[^}]+\}", "X1", path))
        return old.replace("X1", "{}") if old else None

    def rules(self):
        return propose_from_graph(self.graph, self.amap.to_dict(), [], self.policy.parameters)

    def proposed(self):
        """Every check the rules propose, on the original route."""
        return {(c.kind, c.method, self.original(c.method, c.endpoint)) for c in self.rules().accepted}


@pytest.fixture(scope="module")
def worlds(tmp_path_factory):
    har, rows = gen_data.journeys(), gen_data.access_logs(90, random.Random(7))
    made: dict = {}

    def get(name):
        if name not in made:
            d = dialects.Dialect("made-up", MADE_UP) if name == "made-up" else dialects.load(name)
            made[name] = World(d, tmp_path_factory.mktemp(name), har, rows)
        return made[name]
    return get


# -- what a route is read as -----------------------------------------------------------------------------
def test_our_own_routes_read_as_themselves(worlds):
    """So nothing changes for the app the rules were written for."""
    amap = worlds("own").amap
    assert {k: r.path for k, r in ((k, amap.reader.of(e.method, e.path)) for k, e in amap.endpoints.items())
            if r.path != k.split(" ", 1)[1]} == {}
    assert not [e for e in amap.to_dict()["endpoints"] if "reads_as" in e]
    assert not [n for n in worlds("own").graph.of_kind("endpoint").values() if "reads_as" in n]


@pytest.mark.parametrize("name, unread", [
    ("prefix", set()),
    ("synonyms", {"POST /callbacks/vendor", "POST /callbacks/vendor/v1"}),  # read as /webhooks/suppliers
])
def test_a_route_with_listed_words_reads_as_ours(worlds, name, unread):
    w = worlds(name)
    wrong = {k: r.path for k, e in w.amap.endpoints.items()
             if plain((r := w.amap.reader.of(e.method, e.path)).path) != w.original(e.method, e.path)}
    assert set(wrong) == unread


def test_meaning_worked_out_from_recorded_ids_and_fields(worlds):
    amap = worlds("made-up").amap
    read = {k: amap.reader.of(e.method, e.path) for k, e in amap.endpoints.items()}
    ids = read["GET /api/v1/pukim/{pukim_id}"]
    assert (ids.path, ids.how, ids.params) == ("/api/v1/bookings/{booking_id}", "data",
                                               {"booking_id": "pukim_id"})
    booking = "/api/v1/bookings/{booking_id}"
    for route_, ours in ((f"POST {booking}/dukit", f"{booking}/refunds"),
                         (f"POST {booking}/talam", f"{booking}/cancel"),
                         ("POST /api/v1/fivet/lagik", "/api/v1/auth/logout"),
                         ("PATCH /api/v1/lonet/tetik", "/api/v1/agency/profile/email")):
        assert (read[route_].path, read[route_].how, read[route_].inferred) == (ours, "shape", True)
        assert ours.removeprefix("/api/v1").replace("booking_id", "id") in read[route_].why


def test_a_route_that_only_the_router_declares_is_read_by_its_words(worlds):
    reader = worlds("synonyms").amap.reader
    assert reader.of("GET", "/rest/v1/reservations/{x}/attachments").path == \
        "/api/v1/bookings/{booking_id}/documents"
    assert plain(reader.of("GET", "/rest/v1/zorp/{x}").path) == "/rest/v1/zorp/{}"  # nothing known: as it is


def _one_route(method, path, body_fields=(), query=(), answer=None):
    """A route on its own, recorded once with a login, and what it is read as."""
    amap = ApiMap()
    e = amap.endpoint(method, path)
    e.body_fields, e.query_params = dict.fromkeys(body_fields), {q: set() for q in query}
    step = Step(1, method, path, path, {}, None, 200, answer, "a@x.test", None, None, True)
    return Reader(amap, [step], load_naming()).of(method, path)


def test_a_route_that_fits_two_meanings_or_none_keeps_its_own_name():
    none = _one_route("POST", "/api/v1/zorp", ["colour"])
    assert (none.path, none.how, none.why) == ("/api/v1/zorp", "name", "")
    assert _one_route("GET", "/x/blip", query=["next"]).path == "/api/v1/auth/continue"
    assert _one_route("GET", "/x/blip", query=["q"], answer={"offers": []}).path == "/api/v1/search"
    both = _one_route("GET", "/x/blip", query=["q", "next"], answer={"offers": []})
    assert (both.path, both.why) == ("/x/blip", "could be /auth/continue or /search")


# -- naming.yaml ---------------------------------------------------------------------------------------------
def _naming(tmp_path, change):
    raw = yaml.safe_load(NAMING_PATH.read_text(encoding="utf-8"))
    change(raw)
    path = tmp_path / "naming.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return load_naming(path)


@pytest.mark.parametrize("change, says", [
    (lambda r: r["words"]["refunds"].append("reservation"), "already means something else"),
    (lambda r: r["words"]["refunds"].append("bookings"), "already means something else"),
    (lambda r: r["shapes"].append({"route": "POST /zorp"}), "not under words"),
    (lambda r: r["shapes"].append({"route": "POST /holds", "takes": ["("]}), "bad regex"),
    (lambda r: r.update(extra=1), "extra"),
    (lambda r: r.pop("words"), "words"),
])
def test_a_naming_file_that_is_ambiguous_or_malformed_is_refused(tmp_path, change, says):
    with pytest.raises(NamingError, match=says):
        _naming(tmp_path, change)


# -- what rests on a reading: proposals ---------------------------------------------------------------------
@pytest.mark.parametrize("name", ["prefix", "synonyms"])
def test_the_rules_propose_the_same_checks_whatever_the_routes_are_called(worlds, name):
    assert worlds("own").proposed() - worlds(name).proposed() == set()


def test_proposals_name_the_real_route_and_its_own_parameters(worlds):
    w = worlds("synonyms")
    made = {(c.kind, c.endpoint): c for c in w.rules().accepted}
    assert not [e for _, e in made if e.startswith("/api/")]
    admin = made["role_boundary", "/rest/v1/backoffice/agencies/{agency_id}/staff"]
    assert admin.params == {"allowed_roles": ["admin"], "tenant_param": "agency_id"}
    ticket = made["valid_transitions", "/rest/v1/reservations/{reservation_id}/issue"]
    assert ticket.params == {"related_endpoints": ["/rest/v1/reservations/{reservation_id}/settle"]}
    bill = made["no_sensitive_exposure", "/rest/v1/bills/{bill_id}"]
    assert "/rest/v1/reservations/{reservation_id}" in bill.params["related_endpoints"]
    assert any(e.startswith("GET /rest/v1/bills/{bill_id} read as /api/v1/invoices/{invoice_id}")
               for e in bill.evidence)


def test_a_worked_out_meaning_waits_for_its_own_human_decision(worlds):
    rules = worlds("made-up").rules()
    refund = "INV-01@POST /api/v1/bookings/{booking_id}/dukit"
    assert refund in rules.unsure and "INV-01@POST /api/v1/bookings/{booking_id}/refunds" not in rules.unsure
    got = next(c for c in rules.accepted if c.id == refund)
    assert got.confidence < 0.7 and any("its fields and answers" in e for e in got.evidence)
    proposal = Proposal(llm="none")
    settle(proposal, rules)
    assert set(rules.unsure) == set(proposal.low_confidence_ids)


def test_a_check_that_does_not_need_the_meaning_does_not_wait_for_it(worlds):
    """Another company's record under an id: the ids and answers alone say so, whatever the route is called.
    Where the meaning only adds a parameter, the check still waits for its own decision."""
    rules = worlds("made-up").rules()
    pukim = "GET /api/v1/pukim/{pukim_id}"
    assert f"INV-02@{pukim}" in {c.id for c in rules.accepted} and f"INV-02@{pukim}" not in rules.unsure
    leak = next(c for c in rules.accepted if c.id == "INV-08@GET /api/v1/invoices/{invoice_id}")
    assert pukim.removeprefix("GET ") in leak.params["related_endpoints"]
    assert leak.id in rules.unsure and any(f"{pukim} read as" in e for e in leak.evidence)
    assert not [e for c in worlds("own").rules().accepted for e in c.evidence if "read as" in e]


def test_a_check_that_calls_a_route_by_its_meaning_waits_too(worlds):
    """The e-mail change is a listed name; the reset mail the takeover chain asks for next was worked out."""
    takeover = next(c for c in worlds("synonyms").rules().accepted if c.kind == "account_takeover")
    assert takeover.endpoint == "/rest/v1/company/profile/mail-address"
    assert takeover.id in worlds("synonyms").rules().unsure
    assert any("forgot-password/start read as" in e for e in takeover.evidence)


def test_a_listed_word_is_the_teams_own_statement_and_needs_no_extra_decision(worlds):
    """Issue, start and complete are in no list, because they mean many things: those were worked out."""
    unsure = {i.split("@")[1] for i in worlds("synonyms").rules().unsure}
    assert unsure == {
        "POST /rest/v1/reservations/{reservation_id}/issue", "POST /rest/v1/session/forgot-password/start",
        "POST /rest/v1/session/forgot-password/complete",
        "GET /rest/v1/backoffice/agencies/{agency_id}/staff",
        "PATCH /rest/v1/company/profile/mail-address"}  # its takeover chain asks for the reset mail
    assert worlds("own").rules().unsure == worlds("prefix").rules().unsure == []


# -- what rests on a reading: the checks ---------------------------------------------------------------------
class Ctx:
    def __init__(self, *endpoints):
        self.amap = {"endpoints": list(endpoints)}


def ep(method, path, reads_as=None, fields=()):
    return {"method": method, "path": path, "body_fields": dict.fromkeys(fields),
            **({"reads_as": reads_as} if reads_as else {})}


def test_a_check_finds_its_other_steps_by_what_they_stand_for():
    ctx = Ctx(ep("PATCH", "/x/tetik", "/api/v1/agency/profile/email"), ep("PATCH", "/api/v1/profile/email"),
              ep("POST", "/x/tever", "/api/v1/auth/password-reset/confirm"))
    assert route(ctx, "PATCH", EMAIL) == "/api/v1/profile/email"  # its own name comes first
    assert route(ctx, "POST", RESET_CONFIRM) == "/x/tever"
    assert reads_as(ctx, "POST", "/x/tever") == "/api/v1/auth/password-reset/confirm"
    assert reads_as(ctx, "POST", "/unknown") == "/unknown"
    with pytest.raises(Inconclusive):
        route(ctx, "GET", RESET_CONFIRM)


@pytest.mark.parametrize("fields, sent", [
    ((), {"token": "T", "new_password": "N"}),
    (("token", "new_password"), {"token": "T", "new_password": "N"}),
    (("otp", "password", "password_confirm"), {"otp": "T", "password": "N", "password_confirm": "N"}),
    (("resetCode", "newPassword"), {"resetCode": "T", "newPassword": "N"}),
])
def test_a_value_is_sent_under_the_name_the_app_uses(fields, sent):
    ctx = Ctx(ep("POST", "/r", fields=fields))
    assert body(ctx, "POST", "/r", code="T", new_password="N") == sent


def test_the_old_and_the_new_password_are_never_mixed_up():
    for fields in (("current_password", "new_password"), ("password", "new_password"),
                   ("oldPassword", "newPassword"), ()):
        sent = body(Ctx(ep("POST", "/p", fields=fields)), "POST", "/p", password="OLD", new_password="NEW")
        assert sorted(sent.values()) == ["NEW", "OLD"]
        assert all(("new" in k.lower()) == (v == "NEW") for k, v in sent.items())
