"""An app that signs in, names owners and states its version in another way than our travel API needs a
``profile:`` in the run config and no change of code. The library app below is ours and synthetic."""

import json
import re
import secrets

import pytest
import yaml
from fastapi import FastAPI, Header, HTTPException

from preflight.discovery.invariant_schema import CheckPlan
from preflight.execution.client import ApiClient
from preflight.execution.flow import Flow
from preflight.execution.oracle import Account, CheckContext
from preflight.execution.verifier import verify
from preflight.orchestrator import watcher
from preflight.orchestrator.config import ConfigError, load_config
from preflight.recon.api_map import ApiMap, learn_path_values, templatize
from preflight.recon.crawler import crawl
from preflight.recon.har_parser import add_to_map, load_steps
from preflight.recon.logs import add_logs_to_map
from preflight.recon.profile import DEFAULT_PROFILE, TargetProfile, dig
from preflight.safety.gateway import Gateway
from tests.conftest import SAFETY, free_port, start_server

PROFILE = TargetProfile(login_path="/session/v2/open", user_field="handle", password_field="pin_phrase",
                        token_field="result.access", identity_path="/whoami", user_id_field="me.handle",
                        tenant_field="me.handle", role_field="", name_field="", owner_field="kept_by",
                        version_path="")
PEOPLE = {"ann": "ann-long-phrase", "bob": "bob-long-phrase"}
SHELF = {"river-poems": "ann", "sea-charts": "ann", "night-train": "bob", "old-maps": "bob"}


def library(checks_owner: bool) -> FastAPI:
    app, sessions = FastAPI(), {}

    def user(authorization: str) -> str:
        if (who := sessions.get(authorization.removeprefix("Bearer "))) is None:
            raise HTTPException(401)
        return who

    @app.get("/")
    def start():
        return {"library": "open", "strict": checks_owner}

    @app.post("/session/v2/open")
    def login(body: dict):
        if PEOPLE.get(body.get("handle")) != body.get("pin_phrase"):
            raise HTTPException(401)
        token = secrets.token_hex(16)
        sessions[token] = body["handle"]
        return {"result": {"access": token}}

    @app.get("/whoami")
    def whoami(authorization: str = Header("")):
        return {"me": {"handle": user(authorization)}}

    @app.get("/shelf/{title}")
    def item(title: str, authorization: str = Header("")):
        who = user(authorization)
        if title not in SHELF or (checks_owner and SHELF[title] != who):
            raise HTTPException(404)
        return {"title": title, "kept_by": SHELF[title], "note": "x"}

    @app.get("/shelf")
    def shelf(authorization: str = Header("")):
        who = user(authorization)
        return {"items": [{"title": t} for t, owner in SHELF.items() if owner == who]}
    return app


def journeys() -> dict:
    """What each reader normally does, as a browser would have recorded it."""
    out = []

    def add(method, path, status, answer, body=None, auth=True):
        out.append({"request": {"method": method, "url": f"http://library.test{path}", "queryString": [],
                                "headers": [{"name": "Authorization", "value": "x"}] if auth else [],
                                **({"postData": {"text": json.dumps(body)}} if body else {})},
                    "response": {"status": status, "content": {"text": json.dumps(answer)}}})
    for who, phrase in PEOPLE.items():
        mine = [t for t, owner in SHELF.items() if owner == who]
        add("POST", PROFILE.login_path, 200, {"result": {"access": "recorded"}},
            {"handle": who, "pin_phrase": phrase}, auth=False)
        add("GET", "/shelf", 200, {"items": [{"title": t} for t in mine]})
        add("GET", "/whoami", 200, {"me": {"handle": who}})
        for t in mine:
            add("GET", f"/shelf/{t}", 200, {"title": t, "kept_by": who, "note": "x"})
    return {"log": {"entries": out}}


@pytest.fixture
def har(tmp_path):
    path = tmp_path / "j.har"
    path.write_text(json.dumps(journeys()))
    return path


def _map(har, tmp_path) -> ApiMap:
    amap = ApiMap()
    add_to_map(amap, load_steps(har, profile=PROFILE, roles=dict.fromkeys(PEOPLE, "admin")))
    log = tmp_path / "access.jsonl"
    log.write_text("\n".join(json.dumps({"ts": "2026-12-01T00:00:00Z", "method": "GET", "path": p,
                                         "status": 200}) for p in ("/shelf/sea-charts", "/shelf/new")))
    add_logs_to_map(amap, log)
    return amap


@pytest.fixture(params=[False, True], ids=["owner-not-checked", "owner-checked"])
def app_under_test(request, tmp_path, har):
    port = free_port()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        text = re.sub(r"- 8000", f"- {port}", (SAFETY / name).read_text(encoding="utf-8"))
        (tmp_path / name).write_text(text.replace("requests_per_second: 6", "requests_per_second: 500")
                                     .replace("burst: 10", "burst: 500"), encoding="utf-8")
    server, thread = start_server(library(request.param), port)
    gw = Gateway(out_dir=tmp_path / "out", scope_path=tmp_path / "scope.yaml",
                 limits_path=tmp_path / "limits.yaml", reserved_path=tmp_path / "reserved_actions.yaml",
                 login_path=PROFILE.login_path)
    client = ApiClient(gw, f"http://127.0.0.1:{port}")
    accounts = [Account(who, who, "admin", who, phrase) for who, phrase in PEOPLE.items()]
    steps = load_steps(har, profile=PROFILE, roles=dict.fromkeys(PEOPLE, "admin"))
    amap = _map(har, tmp_path)
    yield request.param, client, accounts, amap, CheckContext(
        client, Flow(client, steps, PROFILE), accounts, amap.to_dict(), profile=PROFILE)
    gw.close()
    server.should_exit = True
    thread.join(timeout=5)


def test_tenant_isolation_runs_on_an_app_with_other_names(app_under_test):
    safe, _, _, _, ctx = app_under_test
    verdict = verify(ctx, CheckPlan(invariant_id="INV-02@GET /shelf/{title}", check="tenant_isolation_read",
                                    method="GET", endpoint="/shelf/{title}", params={}))
    assert (verdict.status, verdict.trials) == (("rejected", 1) if safe else ("confirmed", 2)), verdict.reason


def test_the_crawl_and_the_deploy_watcher_use_the_profile(app_under_test):
    safe, client, accounts, amap, _ = app_under_test
    report = crawl(client, accounts, amap, 12, 2, profile=PROFILE)
    assert {p["tenant_id"] for p in report.personas.values()} == set(PEOPLE)
    assert {v.persona for v in report.visits if v.template == "/shelf/{title}" and v.status == 200} == {
        "ann", "bob"}  # followed the titles of each reader's own list
    version = watcher.version(client, PROFILE)
    assert re.fullmatch(r"page-[0-9a-f]{8}", version) and watcher.version(client, PROFILE) == version


def test_sessions_and_roles_come_from_the_identity_call_and_the_config(har):
    steps = load_steps(har, profile=PROFILE, roles=dict.fromkeys(PEOPLE, "admin"))
    assert {(s.session, s.tenant_id, s.role) for s in steps} == {("ann", "ann", "admin"),
                                                                 ("bob", "bob", "admin")}


def test_titles_become_a_parameter_named_after_their_field_and_fixed_routes_stay(har, tmp_path):
    amap = _map(har, tmp_path)
    assert amap.get("GET", "/shelf/{title}").examples["title"] == set(SHELF)
    assert set(amap.keys()) == {"POST /session/v2/open", "GET /shelf", "GET /whoami", "GET /shelf/{title}",
                                "GET /shelf/new"}  # "new" was never data, so it stays a route of its own


@pytest.mark.parametrize(("paths", "named"), [
    (["/a/red", "/a/blue"], {"red": "colour"}),  # only one of the two values is data
    (["/a/red", "/b/blue"], {"red": "colour", "blue": "colour"}),  # one value in each place
])
def test_one_matching_value_is_not_enough_to_call_a_segment_data(paths, named):
    learned = learn_path_values(paths, named)
    assert [templatize(p, learned) for p in paths] == paths


def test_the_defaults_describe_our_own_app():
    p = DEFAULT_PROFILE
    assert p.is_login("/api/v1/auth/login") and p.is_login("/auth/login") and not p.is_login("/api/v1/login")
    answer = {"token": "t", "user": {"id": "u1", "tenant_id": "T-1", "role": "admin", "name": "A"}}
    who = p.who(answer)
    assert (p.token(answer), who.user_id, who.tenant_id, who.role) == ("t", "u1", "T-1", "admin")
    assert dig({"a": [1]}, "a.b") is None and p.token({"token": 5}) == "" and p.token(None) == ""


def test_the_config_sets_the_profile_and_refuses_an_unknown_field(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_ANN_EMAIL", "ann")
    monkeypatch.setenv("PREFLIGHT_ANN_PASSWORD", "ann-long-phrase")
    base = {"target": {"base_url": "http://127.0.0.1:8000"},
            "inputs": {"har": "a", "logs_30d": "b", "logs_90d": "c"},
            "accounts": [{"name": "ann", "tenant": "ann", "role": "admin"}]}
    path = tmp_path / "run" / "config.yaml"
    path.parent.mkdir()
    path.write_text(yaml.safe_dump(base))
    assert load_config(path).profile == DEFAULT_PROFILE
    path.write_text(yaml.safe_dump({**base, "profile": {"owner_field": "kept_by", "version_path": ""}}))
    cfg = load_config(path)
    assert (cfg.profile.owner_field, cfg.profile.version_path) == ("kept_by", "")
    assert cfg.roles == {"ann": "admin"}
    for bad in ({"owner": "x"}, {"login_path": "no-slash"}, {"token_field": ""}):
        path.write_text(yaml.safe_dump({**base, "profile": bad}))
        with pytest.raises(ConfigError, match="profile"):
            load_config(path)
