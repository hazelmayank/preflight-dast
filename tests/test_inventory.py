"""API inventory: every classification, the telemetry failures that must block a zombie label, the
deployment diff and check prioritisation, the AST route reader, the policy loader and the audit record."""

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import yaml

from preflight.inventory.builder import InventoryInputs, build_inventory, load_previous, order_checks
from preflight.inventory.classifier import LABELS, activity, decide
from preflight.inventory.docs import DocumentationError, load_openapi
from preflight.inventory.policy import POLICY_PATH, InventoryPolicyError, load_policy
from preflight.inventory.telemetry import assess
from preflight.recon.api_map import ApiMap
from preflight.recon.route_diff import diff_handlers, routes_from_path, routes_from_source
from target.store import PASSWORD
from tests.conftest import published_inputs

RULES = load_policy().telemetry
END = datetime(2026, 11, 20, tzinfo=UTC)
V0 = "GET /api/v0/bookings/{booking_id}"
DEBUG = "GET /internal/debug/config"
WEBHOOK = "POST /webhooks/supplier"
SEARCH = "GET /api/v1/search"


# ---------------------------------------------------------------- the decision, case by case
@pytest.mark.parametrize(("documented", "deployment", "hits", "telemetry", "label"), [
    (False, "deployed", 5, "complete", "shadow"),           # active route missing from the docs
    (False, "deployed", 0, "insufficient", "shadow"),       # deployed and undocumented, traffic unknown
    (False, "unknown", 3, "partial", "shadow"),             # observed only in traffic, no registry
    (True, "deployed", 1, "insufficient", "documented_active"),  # one request proves activity
    (True, "unknown", 9, "complete", "documented_active"),
    (True, "deployed", 0, "complete", "zombie"),
    (True, "deployed", 0, "partial", "candidate_zombie"),   # quiet, but the logs are not complete
    (True, "unknown", 0, "complete", "candidate_zombie"),   # complete logs, deployment not confirmed
    (True, "deployed", 0, "insufficient", "unknown"),       # cannot tell unused from unlogged
    (True, "unknown", 0, "insufficient", "unknown"),
    (True, "not_in_registry", 0, "complete", "unknown"),    # documented, not deployed: stale docs
])
def test_every_label_follows_from_its_evidence(documented, deployment, hits, telemetry, label):
    got, reason = decide(documented, deployment, hits, telemetry, 30, "openapi.json")
    assert got == label and got in LABELS and reason


def test_zombie_needs_complete_telemetry_and_a_confirmed_deployment():
    combos = [(d, dep, t) for d in (True, False) for dep in ("deployed", "unknown", "not_in_registry")
              for t in ("complete", "partial", "insufficient")]
    zombies = [c for c in combos if decide(c[0], c[1], 0, c[2], 30, "docs")[0] == "zombie"]
    assert zombies == [(True, "deployed", "complete")]


def test_activity_separates_active_inactive_and_unknown():
    assert activity(4, "insufficient") == "active"
    assert activity(0, "complete") == "inactive"
    assert activity(0, "partial") == activity(0, "insufficient") == "unknown"


# ---------------------------------------------------------------- telemetry and its failures
def _logs(tmp_path, days=range(30), per_day=4, route="/api/v1/search", extra=(), name="logs.jsonl"):
    rows = []
    for d in days:
        day = END - timedelta(days=d + 1)
        rows += [{"ts": (day + timedelta(hours=8 + i)).isoformat().replace("+00:00", "Z"),
                  "method": "GET", "path": route, "status": 200} for i in range(per_day)]
    lines = [json.dumps(r) for r in rows] + list(extra)
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n")
    return p


def _manifest(tmp_path, start=END - timedelta(days=90), end=END, rate=1.0, **override):
    data = {"source": "edge", "from": start.isoformat().replace("+00:00", "Z"),
            "to": end.isoformat().replace("+00:00", "Z"), "sampling_rate": rate, **override}
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(data))
    return p


def test_complete_logs_with_a_declared_export(tmp_path):
    t = assess(_logs(tmp_path), _manifest(tmp_path), RULES, 30)
    assert t.status == "complete" and t.problems == []
    assert t.day_coverage == 1.0 and t.max_gap_days == 0 and t.declared_export
    assert t.routes[f"GET {'/api/v1/search'}"].window_hits == 120
    assert t.routes["GET /api/v1/search"].last_request == "2026-11-19T11:00:00Z"


@pytest.mark.parametrize(("case", "status", "problem"), [
    ("no logs", "insufficient", "no access logs"),
    ("missing file", "insufficient", "unreadable"),
    ("empty file", "insufficient", "no readable log rows"),
    ("no manifest", "partial", "no export manifest"),
    ("broken manifest", "partial", "export manifest not used"),
    ("manifest end before start", "partial", "export manifest not used"),
    ("sampled", "partial", "sampled at 0.5"),
    ("five-day outage", "partial", "5 days in a row"),
    ("most days missing", "insufficient", "only 10 of 30 days"),
    ("export starts late", "partial", "after the window start"),
    ("malformed rows", "partial", "unreadable or outside the declared export"),
    ("rows outside the export", "partial", "unreadable or outside the declared export"),
])
def test_telemetry_failures_are_never_complete(tmp_path, case, status, problem):
    logs, manifest = _logs(tmp_path), _manifest(tmp_path)
    if case == "no logs":
        logs = None
    elif case == "missing file":
        logs = tmp_path / "gone.jsonl"
    elif case == "empty file":
        logs.write_text("")
    elif case == "no manifest":
        manifest = None
    elif case == "broken manifest":
        manifest.write_text("{not json")
    elif case == "manifest end before start":
        manifest = _manifest(tmp_path, start=END, end=END - timedelta(days=1))
    elif case == "sampled":
        manifest = _manifest(tmp_path, rate=0.5)
    elif case == "five-day outage":
        logs = _logs(tmp_path, days=[d for d in range(30) if not 10 <= d < 15])
    elif case == "most days missing":
        logs = _logs(tmp_path, days=range(10))
    elif case == "export starts late":
        manifest = _manifest(tmp_path, start=END - timedelta(days=20))
    elif case == "malformed rows":
        bad = [{"ts": "yesterday", "method": "GET", "path": "/x"},
               {"ts": "2026-11-10T00:00:00Z", "method": "BREW", "path": "/x"}, [1, 2]]
        logs = _logs(tmp_path, extra=["{oops"] + [json.dumps(b) for b in bad])
    elif case == "rows outside the export":
        late = json.dumps({"ts": "2026-12-01T00:00:00Z", "method": "GET", "path": "/api/v1/search"})
        logs = _logs(tmp_path, extra=[late] * 5)
    t = assess(logs, manifest, RULES, 30)
    assert t.status == status, t.problems
    assert any(problem in p for p in t.problems), t.problems


def test_rows_outside_the_export_are_not_counted_as_traffic(tmp_path):
    late = json.dumps({"ts": "2026-12-01T00:00:00Z", "method": "GET", "path": "/api/v1/late"})
    t = assess(_logs(tmp_path, extra=[late]), _manifest(tmp_path), RULES, 30)
    assert "GET /api/v1/late" not in t.routes and t.malformed == 1


def test_without_a_manifest_the_window_ends_at_the_last_row_and_is_marked(tmp_path):
    t = assess(_logs(tmp_path), None, RULES.model_copy(update={"require_declared_export": False}), 30)
    assert t.status == "complete" and not t.declared_export
    assert t.window_end == "2026-11-19T11:00:01Z"


# ---------------------------------------------------------------- the synthetic target, end to end
@pytest.fixture(scope="module")
def published(tmp_path_factory):
    return published_inputs(tmp_path_factory.mktemp("inventory"))


def _build(published, **change):
    amap, _, f = published
    inp = replace(InventoryInputs(amap, f["logs"], f["telemetry"], f["openapi"], f["routes"]), **change)
    return build_inventory(inp, "v1.0.0")


def _labels(inv):
    return {x.endpoint: x for x in inv.labels}


def test_undocumented_active_routes_are_shadow(published):
    lab = _labels(_build(published))
    for key in (DEBUG, WEBHOOK):
        assert lab[key].label == "shadow" and lab[key].activity == "active"
        assert not lab[key].documented and lab[key].deployment == "deployed" and lab[key].hits_window > 0


def test_documented_unused_route_is_zombie_with_sufficient_evidence(published):
    inv = _build(published)
    v0 = _labels(inv)[V0]
    assert inv.telemetry.status == "complete"
    assert v0.label == "zombie" and v0.activity == "inactive"
    assert v0.documented and v0.deployment == "deployed" and v0.hits_window == 0 and v0.hits_total > 0
    assert v0.last_request < inv.telemetry.window_start  # its last call was before the window
    assert inv.counts()["zombie"] == 1  # nothing else is called a zombie


def test_everything_else_is_documented_and_active(published):
    lab = _labels(_build(published))
    odd = {k for k, v in lab.items() if v.label != "documented_active"}
    assert odd == {V0, DEBUG, WEBHOOK}
    assert lab[SEARCH].activity == "active" and "openapi" in lab[SEARCH].sources


def test_harness_routes_are_excluded_with_a_reason(published):
    inv = _build(published)
    excluded = {e["endpoint"]: e["reason"] for e in inv.excluded}
    assert {"POST /_deploy", "POST /_fixtures/reset", "GET /_mail/messages", "GET /_version"} <= set(excluded)
    assert all(excluded.values()) and not set(excluded) & {x.endpoint for x in inv.labels}


@pytest.mark.parametrize("break_it", ["no manifest", "sampled", "outage", "short history", "no logs"])
def test_incomplete_telemetry_never_yields_a_zombie(published, tmp_path, break_it):
    _, _, f = published
    rows = [json.loads(x) for x in f["logs"].read_text().splitlines() if x.strip()]
    change: dict = {}
    if break_it == "no manifest":
        change = {"telemetry_manifest": None}
    elif break_it == "sampled":
        m = json.loads(f["telemetry"].read_text()) | {"sampling_rate": 0.1}
        (tmp_path / "m.json").write_text(json.dumps(m))
        change = {"telemetry_manifest": tmp_path / "m.json"}
    elif break_it == "outage":  # the collector was down for a week inside the window
        kept = [r for r in rows if not "2026-11-01" <= r["ts"][:10] <= "2026-11-07"]
        (tmp_path / "l.jsonl").write_text("\n".join(json.dumps(r) for r in kept))
        change = {"logs": tmp_path / "l.jsonl"}
    elif break_it == "short history":  # only the last 10 days were kept
        kept = [r for r in rows if r["ts"] >= "2026-11-10"]
        (tmp_path / "l.jsonl").write_text("\n".join(json.dumps(r) for r in kept))
        m = json.loads(f["telemetry"].read_text()) | {"from": "2026-11-10T00:00:00Z"}
        (tmp_path / "m.json").write_text(json.dumps(m))
        change = {"logs": tmp_path / "l.jsonl", "telemetry_manifest": tmp_path / "m.json"}
    elif break_it == "no logs":
        change = {"logs": None, "telemetry_manifest": None}
    inv = _build(published, **change)
    lab = _labels(inv)
    assert inv.telemetry.status != "complete" and inv.counts()["zombie"] == 0
    assert lab[V0].label in ("candidate_zombie", "unknown") and lab[V0].activity == "unknown"
    assert lab[DEBUG].label == "shadow"  # missing from the docs whatever the logs say


def test_zombie_without_a_route_registry_stays_a_candidate(published):
    lab = _labels(_build(published, routes=None))
    assert lab[V0].label == "candidate_zombie" and lab[V0].deployment == "unknown"


def test_documented_route_missing_from_the_registry_is_unknown(published, tmp_path):
    _, _, f = published
    dump = json.loads(f["routes"].read_text())
    dump["routes"] = [r for r in dump["routes"] if not r["path"].startswith("/api/v0/")]
    (tmp_path / "r.json").write_text(json.dumps(dump))
    lab = _labels(_build(published, routes=tmp_path / "r.json"))
    assert lab[V0].label == "unknown" and lab[V0].deployment == "not_in_registry"
    assert "stale" in lab[V0].reason


def test_openapi_is_optional_and_the_client_surface_stands_in(published):
    inv = _build(published, openapi=None)
    lab = _labels(inv)
    assert inv.documentation.source == "client_surface"
    assert lab[DEBUG].label == lab[WEBHOOK].label == "shadow"
    assert lab[V0].label == "shadow"  # the front-end never calls v0, so nothing documents it
    assert lab[SEARCH].label == "documented_active"


def test_an_unreadable_openapi_falls_back_and_says_so(published, tmp_path):
    (tmp_path / "bad.json").write_text('{"openapi": "3.0.0", "paths": {"no-slash": {}}}')
    inv = _build(published, openapi=tmp_path / "bad.json")
    assert inv.documentation.source == "client_surface"
    assert any("OpenAPI not used" in p for p in inv.problems)


def test_openapi_loader_reads_paths_and_methods_only(tmp_path):
    doc = {"openapi": "3.1.0", "info": {"title": "T"}, "paths": {
        "/a/{aid}": {"get": {}, "parameters": [], "summary": "x"}, "/b": {"POST": {}, "options": {}}}}
    (tmp_path / "o.yaml").write_text(yaml.safe_dump(doc))
    d = load_openapi(tmp_path / "o.yaml")
    assert d.keys == {"GET /a/{a_id}", "POST /b"} and d.title == "T"
    for bad in ({"paths": {}}, {"openapi": "3", "paths": []}, [1], {"openapi": "3", "paths": {"/x y": {}}}):
        (tmp_path / "x.json").write_text(json.dumps(bad))
        with pytest.raises(DocumentationError):
            load_openapi(tmp_path / "x.json")


def test_inventory_is_auditable(published):
    _, _, f = published
    inv = _build(published)
    doc = json.loads(json.dumps(inv.to_dict()))  # plain JSON
    assert doc["schema"] == "preflight.inventory/1" and doc["version"] == "v1.0.0"
    assert doc["policy_sha256"] == hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest()
    for name, file in (("logs", "logs"), ("telemetry_manifest", "telemetry"), ("openapi", "openapi"),
                       ("routes", "routes")):
        assert doc["inputs"][name]["sha256"] == hashlib.sha256(f[file].read_bytes()).hexdigest()
    assert doc["telemetry"]["window_days"] == 30 and doc["telemetry"]["status"] == "complete"
    assert doc["documentation"]["source"] == "openapi"
    for r in doc["routes"]:
        assert r["label"] in LABELS and r["reason"] and r["activity"] in ("active", "inactive", "unknown")
        assert {"hits_window", "last_request", "deployment", "documented"} <= set(r)
    text = json.dumps(doc)
    assert PASSWORD not in text and "@acme.test" not in text and "Bearer" not in text


def test_the_api_map_alone_still_gives_an_inventory():
    amap = ApiMap()
    amap.endpoint("GET", "/api/v1/x").sources.add("js")
    inv = build_inventory(InventoryInputs(amap))
    x = inv.labels[0]
    assert inv.telemetry.status == "insufficient" and x.label == "unknown" and x.activity == "unknown"


# ---------------------------------------------------------------- deployment diff and prioritisation
def test_first_deploy_is_a_baseline(published):
    inv = _build(published)
    assert inv.changes["previous_version"] is None and {x.change for x in inv.labels} == {"baseline"}


def test_unchanged_redeploy_has_an_empty_diff(published):
    first = _build(published).to_dict()
    second = build_inventory(InventoryInputs(*_inputs(published)), "v1.1.0", first)
    assert second.changes["new"] == second.changes["removed"] == [] and second.changes["changed"] == {}
    assert {x.change for x in second.labels} == {"unchanged"} and second.prioritised() == set()
    assert [h["version"] for h in second.history] == ["v1.0.0", "v1.1.0"]


def _inputs(published):
    amap, _, f = published
    return amap, f["logs"], f["telemetry"], f["openapi"], f["routes"]


def test_new_removed_and_changed_routes_are_found(published, tmp_path):
    amap, _, f = published
    previous = _build(published).to_dict()
    dump = json.loads(f["routes"].read_text())
    dump["routes"] = [r for r in dump["routes"] if r["path"] != "/api/v1/suppliers/test-connection"]
    dump["routes"].append({"method": "POST", "path": "/api/v1/bookings/{bid}/split", "name": "split"})
    for r in dump["routes"]:
        if r["path"] == "/api/v1/users/{uid}":
            r["name"] = "update_user_v2"  # the router now maps it to another handler
    (tmp_path / "r.json").write_text(json.dumps(dump))
    inv = build_inventory(InventoryInputs(amap, f["logs"], f["telemetry"], f["openapi"], tmp_path / "r.json"),
                          "v1.1.0", previous)
    lab = _labels(inv)
    assert inv.changes["new"] == ["POST /api/v1/bookings/{booking_id}/split"]
    assert inv.changes["removed"] == ["POST /api/v1/suppliers/test-connection"]
    assert list(inv.changes["changed"]) == ["PATCH /api/v1/users/{user_id}"]
    assert lab["POST /api/v1/bookings/{booking_id}/split"].change == "new"
    assert lab["POST /api/v1/bookings/{booking_id}/split"].label == "shadow"  # deployed, not documented
    assert lab["PATCH /api/v1/users/{user_id}"].change == "changed"
    assert inv.prioritised() == {"POST /api/v1/bookings/{booking_id}/split", "PATCH /api/v1/users/{user_id}"}


def test_checks_on_new_or_changed_routes_run_first_then_all_the_others():
    plans = {i: SimpleNamespace(method=m, endpoint=p) for i, m, p in [
        ("INV-01", "POST", "/api/v1/bookings/{booking_id}/refunds"),
        ("INV-02", "GET", "/api/v1/bookings"),
        ("INV-03", "PATCH", "/api/v1/users/{user_id}"),
        ("INV-05", "POST", "/api/v1/bookings/{booking_id}/pay")]}
    changed = {"PATCH /api/v1/users/{user_id}", "POST /api/v1/bookings/{booking_id}/pay"}
    first, rest = order_checks(plans, changed)
    assert first == ["INV-03", "INV-05"] and rest == ["INV-01", "INV-02"]
    assert order_checks(plans, set()) == ([], sorted(plans))  # nothing changed: every check still runs


APP_V1 = '''
from fastapi import APIRouter, FastAPI
app = FastAPI()
router = APIRouter(prefix="/api/v1")
admin = APIRouter()

@router.get("/bookings/{bid}")
async def get_booking(bid: str):
    return {"id": bid}

@router.post("/bookings/{bid}/pay")
def pay(bid: str):
    return charge(bid)  # charge once

@admin.get("/tenants/{tid}/users")
def users(tid): return []

app.include_router(router)
app.include_router(admin, prefix="/api/v1/admin")
'''


def test_ast_reads_routes_with_router_prefixes():
    got = routes_from_source(APP_V1)
    assert set(got.handlers) == {"GET /api/v1/bookings/{booking_id}",
                                 "POST /api/v1/bookings/{booking_id}/pay",
                                 "GET /api/v1/admin/tenants/{tenant_id}/users"}
    assert got.problems == []


def test_ast_diff_ignores_comments_and_formatting_but_not_code():
    v1 = routes_from_source(APP_V1).handlers
    cosmetic = routes_from_source(APP_V1.replace("# charge once", "# changed comment")
                                  .replace("def users(tid): return []", "def users(tid):\n\n    return []"))
    assert diff_handlers(v1, cosmetic.handlers).changed == ()
    real = routes_from_source(APP_V1.replace("return charge(bid)", "return charge(bid, twice=True)")
                              + '\n@router.delete("/bookings/{bid}")\ndef delete(bid): ...\n')
    d = diff_handlers(v1, real.handlers)
    assert d.changed == ("POST /api/v1/bookings/{booking_id}/pay",)
    assert d.added == ("DELETE /api/v1/bookings/{booking_id}",) and d.removed == ()


def test_ast_reads_flask_style_routes():
    src = ('bp = Blueprint("b", __name__, url_prefix="/api")\n'
           '@bp.route("/items/<id>", methods=["GET", "DELETE"])\ndef item(id): ...\n'
           '@bp.route("/ping")\ndef ping(): ...\n')
    assert set(routes_from_source(src).handlers) == {"GET /api/items/<id>", "DELETE /api/items/<id>",
                                                     "GET /api/ping"}


def test_handler_change_in_the_source_snapshot_puts_the_route_first(published, tmp_path):
    amap, _, f = published
    src = tmp_path / "app.py"
    src.write_text(APP_V1)
    base = InventoryInputs(amap, f["logs"], f["telemetry"], f["openapi"], f["routes"], source_snapshot=src)
    previous = build_inventory(base, "v1.0.0").to_dict()
    src.write_text(APP_V1.replace("return charge(bid)", "return charge(bid, twice=True)"))
    inv = build_inventory(base, "v1.1.0", previous)
    assert inv.changes["handlers_changed"] == ["POST /api/v1/bookings/{booking_id}/pay"]
    assert inv.changes["changed"] == {"POST /api/v1/bookings/{booking_id}/pay": "handler code changed"}
    assert inv.prioritised() == {"POST /api/v1/bookings/{booking_id}/pay"}


def test_source_is_parsed_never_run(tmp_path):
    marker = tmp_path / "ran.txt"
    src = tmp_path / "evil.py"
    src.write_text(f'open({str(marker)!r}, "w").write("ran")\n@app.get("/x")\ndef x(): ...\n')
    got = routes_from_path(src)
    assert set(got.handlers) == {"GET /x"} and not marker.exists()


def test_source_that_does_not_parse_is_reported_and_skipped(tmp_path):
    (tmp_path / "ok.py").write_text('@app.get("/ok")\ndef ok(): ...\n')
    (tmp_path / "broken.py").write_text("def (:\n")
    got = routes_from_path(tmp_path)
    assert set(got.handlers) == {"GET /ok"} and any("broken.py not parsed" in p for p in got.problems)


def test_previous_inventory_must_be_ours(tmp_path):
    p = tmp_path / "inventory.json"
    assert load_previous(p) is None
    p.write_text('{"schema": "other", "routes": []}')
    assert load_previous(p) is None
    p.write_text("not json")
    assert load_previous(p) is None


# ---------------------------------------------------------------- policy
def test_policy_loads_and_is_strict(tmp_path):
    pol = load_policy()
    assert pol.observation.window_days == 30 and pol.telemetry.require_declared_export
    raw = yaml.safe_load(POLICY_PATH.read_text())
    for broken in (
        {**raw, "surprise": 1},
        {**raw, "observation": {"window_days": 1}},
        {**raw, "telemetry": {**raw["telemetry"], "partial_day_coverage": 0.99}},
        {**raw, "telemetry": {**raw["telemetry"], "min_sampling_rate": 0}},
        {**raw, "non_api": [{"pattern": "([", "reason": "x"}]},
    ):
        (tmp_path / "p.yaml").write_text(yaml.safe_dump(broken))
        with pytest.raises(InventoryPolicyError):
            load_policy(tmp_path / "p.yaml")
