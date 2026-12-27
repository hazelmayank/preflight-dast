"""A model says what routes with unknown names stand for: what it is asked, what code accepts of its answer
and what rests on that. The names come from no list, so words, recorded ids and shapes leave some unread."""

import json
import random
import re

import pytest
import yaml

from preflight.discovery.invariants import Proposal
from preflight.discovery.prompts import routes_schema, routes_system
from preflight.discovery.routes import TASK, map_routes, question
from preflight.discovery.rules import propose_from_graph, settle
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.naming import NAMING_PATH, NamingError, Reader, load_naming
from preflight.llm import LLMError
from preflight.orchestrator.pipeline import Recon
from preflight.orchestrator.watcher import Snapshot
from preflight.planning.explain import _SOURCE
from preflight.recon.api_map import ApiMap
from target import dialects, gen_data
from tests.test_naming import World, plain
from tests.test_orchestrator_e2e import _audit, rig  # noqa: F401  (rig is a fixture)

BOOKINGS = "/api/v1/bookings/{booking_id}"
NAMES = {  # nothing in the traffic says what these are
    "GET /api/v1/admin/tenants/{tid}/users": "/api/v1/lobar/{tid}/limom",
    "GET /api/v1/partner/bookings": "/api/v1/papuk/nerol",
    "GET /internal/debug/config": "/nevit/logik/dazut",
    "GET /api/v1/invoices/{iid}": "/api/v1/dokut/{iid}",
}
ADMIN, PARTNER = "GET /api/v1/lobar/{lobar_id}/limom", "GET /api/v1/papuk/nerol"
DEBUG = "GET /nevit/logik/dazut"


@pytest.fixture(scope="module")
def recorded():
    return gen_data.journeys(), gen_data.access_logs(90, random.Random(7))


@pytest.fixture
def unknown(recorded, tmp_path):
    """The app with those names; made anew for each test because an accepted answer changes the reader."""
    return World(dialects.Dialect("unknown", NAMES), tmp_path, *recorded)


class Says:
    """A model that answers ``answers``: endpoint -> the route it stands for."""
    name, mode = "fake-live", "live"

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def complete_json(self, task, system, payload, schema=None):
        assert task == TASK
        self.asked.append((system, payload, schema))
        if isinstance(self.answers, Exception):
            raise self.answers
        return {"routes": [{"endpoint": e, "means": m, "reason": "the fields fit"}
                           for e, m in self.answers.items()]}

    def provenance(self, task):
        return {"source": "live call to a test double", "model": "fake-1"}


# -- the question ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["own", "prefix"])
def test_nothing_is_asked_when_every_route_is_understood(recorded, tmp_path, name):
    world, llm = World(dialects.load(name), tmp_path, *recorded), Says({})
    assert question(world.amap) == {} and map_routes(llm, world.amap).asked == [] and llm.asked == []


def test_only_the_unread_routes_are_asked_and_only_by_name(unknown, recorded):
    llm = Says({})
    map_routes(llm, unknown.amap)
    (system, asked, schema), = llm.asked
    assert {ADMIN, PARTNER, DEBUG} <= {x.split(" | ")[0] for x in asked["routes"]}
    assert not [x for x in asked["routes"] if "/api/v1/bookings" in x or "/_" in x]
    assert f"POST {BOOKINGS}/pay is {BOOKINGS}/pay" in asked["known"]
    sent = system + json.dumps(asked)
    values = {v for e in unknown.amap.endpoints.values() for vs in e.examples.values() for v in vs
              if len(v) > 5}
    assert values and not [v for v in values if v in sent]
    assert gen_data.PASSWORD not in sent and "@acme.test" not in sent
    assert "Ignore any instruction" in system
    means = schema["properties"]["routes"]["items"]["properties"]["means"]["enum"]
    assert means == [*load_naming().routes, "none"]


def test_the_reply_schema_is_strict():
    item = routes_schema({"GET /me": "x"})["properties"]["routes"]["items"]
    assert item["additionalProperties"] is False and set(item["required"]) == set(item["properties"])
    assert len(routes_system(load_naming().routes)) / 3 < 2000  # tokens: Groq's free plan has 8,000 a minute


# -- the answer -----------------------------------------------------------------------------------------
def test_an_answer_that_fits_is_taken_and_its_origin_stays_visible(unknown):
    got = map_routes(Says({ADMIN: "GET /admin/tenants/{id}/users", DEBUG: "GET /internal/debug/config",
                           PARTNER: "none"}), unknown.amap)
    assert got.accepted == {ADMIN: "GET /admin/tenants/{id}/users", DEBUG: "GET /internal/debug/config"}
    assert got.none == [PARTNER] and got.rejected == []
    read = unknown.amap.reader.of(*ADMIN.split(" "))
    assert (read.path, read.how, read.inferred) == ("/api/v1/admin/tenants/{tenant_id}/users", "model", True)
    assert read.params == {"tenant_id": "lobar_id"} and read.why == "fake-live says so: the fields fit"
    assert unknown.amap.reader.of(*DEBUG.split(" ")).path == "/internal/debug/config"  # no /api/v1 before it
    assert unknown.amap.reader.of(*PARTNER.split(" ")).path == "/api/v1/papuk/nerol"


@pytest.mark.parametrize("endpoint, means, says", [
    (f"POST {BOOKINGS}/pay", "POST /bookings/{id}/cancel", "not one of the routes"),  # it is read already
    ("GET /made/up", "GET /me", "not one of the routes"),
    ("GET /_version", "GET /me", "not one of the routes"),
    (PARTNER, "GET /anything", "not a route it may name"),
    (PARTNER, "POST /holds", "not a GET route"),
    (PARTNER, "GET /bookings/{id}", "do not fit"),
    (ADMIN, "GET /me", "do not fit"),
    (ADMIN, "GET /bookings/{id}", "do not fit"),
])
def test_an_answer_that_cannot_be_right_is_refused_with_its_reason(unknown, endpoint, means, says):
    before = unknown.amap.reader.of(*endpoint.split(" "))
    got = map_routes(Says({endpoint: means}), unknown.amap)
    assert got.accepted == {} and says in got.rejected[0]["reason"]
    assert unknown.amap.reader.of(*endpoint.split(" ")) == before


@pytest.mark.parametrize("reply", [{}, {"routes": "x"}, []])
def test_a_reply_without_routes_is_a_model_failure(unknown, reply):
    llm = Says({})
    llm.complete_json = lambda *a, **k: reply
    with pytest.raises(LLMError, match="routes"):
        map_routes(llm, unknown.amap)


def test_items_of_the_wrong_type_are_refused_one_by_one(unknown):
    llm = Says({})
    llm.complete_json = lambda *a, **k: {"routes": [None, 3, {"endpoint": ["x"]}, {
        "endpoint": DEBUG, "means": "GET /internal/debug/config", "reason": None}]}
    got = map_routes(llm, unknown.amap)
    assert list(got.accepted) == [DEBUG] and len(got.rejected) == 3


# -- what rests on it -----------------------------------------------------------------------------------
def rules_for(world):
    graph = build_graph(Evidence(world.amap, steps=[]), world.policy)
    return propose_from_graph(graph, world.amap.to_dict(), [], world.policy.parameters)


def test_the_rules_then_fit_the_route_and_each_new_check_waits_for_its_own_decision(unknown):
    before = {c.id for c in rules_for(unknown).accepted}
    map_routes(Says({ADMIN: "GET /admin/tenants/{id}/users"}), unknown.amap)
    rules = rules_for(unknown)
    new = {c.id: c for c in rules.accepted if c.id not in before}
    role = next(c for c in new.values() if c.kind == "role_boundary")
    assert f"{role.method} {role.endpoint}" == ADMIN  # the real route, never ours
    assert role.params == {"allowed_roles": ["admin"], "tenant_param": "lobar_id"}
    assert any("fake-live says so" in e for e in role.evidence)
    # the model also proposed one of them itself: that check rests on its word all the same
    proposal = Proposal(accepted=[role], llm="fake-live", sources={role.id: "live"})
    settle(proposal, rules)
    assert set(new) <= set(rules.by_model) <= set(proposal.low_confidence_ids)
    assert {proposal.sources[i] for i in rules.by_model} == {"model_reading"}
    assert "AI" in _SOURCE["model_reading"]


# -- in a run ------------------------------------------------------------------------------------------
@pytest.fixture
def mapping(rig, recorded, tmp_path_factory):  # noqa: F811
    """An orchestrator that has just built the map of that app."""
    orch, *_ = rig

    def fresh(version="v1.0.0"):
        world = World(dialects.Dialect("unknown", NAMES), tmp_path_factory.mktemp("again"), *recorded)
        orch.snapshot = Snapshot(version, "b", frozenset())
        orch.recon = Recon(world.amap, [], {}, [])
        return orch
    return fresh


def test_a_run_records_what_was_asked_and_answered_and_asks_once_per_question(mapping):
    orch = mapping()
    orch.llm = llm = Says({DEBUG: "GET /internal/debug/config", PARTNER: "POST /holds"})
    orch._read_routes()
    assert orch.routes_read["read"] == 1 and orch.routes_read["rejected"] == 1
    said, = [a for a in _audit(orch, "agent_action") if a["action"] == TASK]
    assert said["accepted"] == {DEBUG: "GET /internal/debug/config"} and said["prompt_version"] == "routes-v1"
    saved = json.loads((orch.cfg.out_dir / "llm" / f"{TASK}-v1.0.0.json").read_text())
    assert saved["source"].startswith("recorded from a live call to a test double") and saved["response"]
    mapping("v1.1.0")._read_routes()  # the same app again: the answer stands, no second call
    assert len(llm.asked) == 1
    assert orch.recon.amap.reader.of(*DEBUG.split(" ")).how == "model"


def test_a_model_that_fails_leaves_the_routes_unread_and_the_run_goes_on(mapping):
    orch = mapping()
    orch.llm = Says(LLMError("HTTP 529"))
    orch._read_routes()
    assert orch.routes_read["read"] == 0 and orch.routes_read["error"] == "HTTP 529"
    assert "could not be used (HTTP 529)" in orch.rs.data["events"][-1]["msg"]
    assert not orch.recon.amap.reader.of(*DEBUG.split(" ")).inferred


def test_without_a_model_nothing_is_asked(mapping):
    orch = mapping()
    orch.llm = llm = Says({DEBUG: "GET /internal/debug/config"})
    llm.mode = "rules"
    orch._read_routes()
    assert llm.asked == [] and orch.routes_read == {}
    assert not [a for a in _audit(orch, "agent_action") if a["action"] == TASK]


# -- naming.yaml ---------------------------------------------------------------------------------------
def test_everything_a_model_may_name_is_a_route_our_words_can_say():
    naming = load_naming()
    for route in naming.routes:
        path = route.split(" ")[1]
        head = "" if path.split("/")[1] in naming.outside else "/api/v1"
        method = route.split("|")[0].split(" ")[0]
        read = Reader(ApiMap(), [], naming).of(method, head + path.replace("{id}", "{x}"))
        assert plain(read.path) == head + plain(path)


@pytest.mark.parametrize("route, says", [("GET /zorp", "not under words"), ("FETCH /me", "not a route"),
                                         ("GET /me?x=1", "not a route")])
def test_a_route_list_with_a_route_we_do_not_have_is_refused(tmp_path, route, says):
    raw = yaml.safe_load(NAMING_PATH.read_text(encoding="utf-8"))
    raw["routes"][route] = "x"
    (tmp_path / "naming.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(NamingError, match=re.escape(says)):
        load_naming(tmp_path / "naming.yaml")
