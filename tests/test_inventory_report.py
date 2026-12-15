"""Shadow / zombie report and the inferred OpenAPI: every reported fact, the zombie evidence guard,
incomplete telemetry, recommendations, and explicit confirmed-versus-inferred metadata."""

import json
from dataclasses import replace

import pytest

from preflight.inventory.builder import InventoryInputs, build_inventory
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.inventory.policy import load_policy
from preflight.inventory.report import build_report, to_markdown, zombie_evidence
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.policy import load_policy as load_kg_policy
from preflight.recon.api_map import ApiMap
from target.store import PASSWORD
from tests.conftest import published_inputs

POLICY = load_policy()
V0 = "GET /api/v0/bookings/{booking_id}"
DEBUG = "GET /internal/debug/config"
WEBHOOK = "POST /webhooks/supplier"
COMPLETE = {"status": "complete", "declared_export": True, "window_start": "2026-10-21T00:00:00Z",
            "window_end": "2026-11-20T00:00:00Z", "window_days": 30, "day_coverage": 1.0,
            "days_with_rows": 30, "max_gap_days": 0, "sampling_rate": 1.0, "malformed": 0, "problems": []}


def _route(endpoint, label, **kw):
    base = {"endpoint": endpoint, "label": label, "reason": f"{label} because", "activity": "inactive",
            "documented": label != "shadow", "deployment": "deployed", "hits_window": 0, "hits_total": 14,
            "last_request": "2026-10-15T09:00:00Z", "sources": ["logs", "router"], "change": "unchanged",
            "change_reason": "", "previous": None}
    return base | kw


def _inventory(*routes, telemetry=COMPLETE, previous_version="v1.0.0"):
    return {"version": "v1.1.0", "policy_sha256": "abc", "telemetry": telemetry,
            "documentation": {"source": "openapi"}, "changes": {"previous_version": previous_version},
            "routes": list(routes)}


def _one(report, endpoint):
    return next(e for e in report["endpoints"] if e["endpoint"] == endpoint)


# ---------------------------------------------------------------- what every entry carries
def test_every_reported_endpoint_has_each_section():
    nodes = {f"endpoint:{V0}": {"exists": True, "allowed_methods": ["GET"], "needs_auth": False,
                                "auth_basis": "anonymous_probe", "anonymous_access": True,
                                "anonymous_status": 200,
                                "anonymous_fields": ["id", "status"], "response_fields": ["id", "status"],
                                "active_evidence_from": "v1.0.0"}}
    prev = {"version": "v1.0.0", "label": "zombie", "hits_window": 0, "deployment": "deployed"}
    rep = build_report(_inventory(_route(V0, "zombie", previous=prev)), POLICY, nodes)
    e = _one(rep, V0)
    assert e["last_seen"] == {"last_request": "2026-10-15T09:00:00Z", "hits_window": 0, "hits_total": 14,
                              "evidence": "confirmed", "source": "access logs"}
    assert e["observation_window"] == {"start": "2026-10-21T00:00:00Z", "end": "2026-11-20T00:00:00Z",
                                       "days": 30}
    c = e["logging_completeness"]
    assert c["status"] == "complete" and c["day_coverage"] == 1.0
    r = e["reachability"]
    assert r["anonymous_access"] is True and r["auth_evidence"] == "confirmed" and r["probed_in"] == "v1.0.0"
    assert r["responds"] is True and r["responds_evidence"] == "confirmed"
    assert r["deployed_evidence"] == "confirmed"
    assert e["sensitive_data"] == {"fields": [], "exposed": False, "evidence": "confirmed",
                                   "returned_to_anonymous_caller": [], "anonymous_evidence": "confirmed"}
    v = e["versions"]
    assert (v["current_version"], v["previous_version"]) == ("v1.1.0", "v1.0.0")
    assert v["previous_label"] == "zombie"
    assert v["label_changed"] is False
    assert e["owner"]["team"] == "bookings-team" and e["owner"]["evidence"] == "inferred"
    assert e["recommendation"]["action"] == "decommission" and e["recommendation"]["urgency"] == "high"


@pytest.mark.parametrize(("label", "node", "action", "urgency"), [
    ("zombie", {"anonymous_access": True, "auth_basis": "anonymous_probe"}, "decommission", "high"),
    ("zombie", {"response_fields": ["internal_margin"]}, "decommission", "high"),
    ("zombie", None, "decommission", "medium"),
    ("candidate_zombie", {"anonymous_access": True, "auth_basis": "anonymous_probe"}, "restrict", "medium"),
    ("shadow", {"anonymous_access": True, "auth_basis": "anonymous_probe"}, "restrict", "high"),
    ("shadow", {"anonymous_fields": ["jwt_secret"], "response_fields": ["jwt_secret"]}, "restrict", "high"),
    ("shadow", {"needs_auth": True, "anonymous_access": False, "auth_basis": "anonymous_probe",
                "response_fields": ["id"]}, "update", "medium"),
    ("shadow", None, "update", "medium"),
])
def test_recommendation_follows_the_evidence(label, node, action, urgency):
    rep = build_report(_inventory(_route(DEBUG, label)), POLICY, {f"endpoint:{DEBUG}": node} if node else {})
    rec = _one(rep, DEBUG)["recommendation"]
    assert (rec["action"], rec["urgency"]) == (action, urgency) and rec["why"]


def test_untested_facts_are_unknown_never_safe():
    e = _one(build_report(_inventory(_route(WEBHOOK, "shadow")), POLICY, None), WEBHOOK)
    assert e["reachability"]["anonymous_access"] is None and e["reachability"]["auth_evidence"] == "unknown"
    assert e["sensitive_data"]["exposed"] is None and e["sensitive_data"]["evidence"] == "unknown"
    assert e["sensitive_data"]["returned_to_anonymous_caller"] is None
    md = to_markdown(build_report(_inventory(_route(WEBHOOK, "shadow")), POLICY, None))
    assert "anonymous access unknown" in md and "Sensitive data: none (unknown)" in md


def test_sensitive_fields_come_from_the_shared_list_and_only_names_are_kept():
    node = {"response_fields": ["id", "jwt_secret", "passport_no", "internal_margin", "status"],
            "anonymous_fields": ["jwt_secret"], "anonymous_access": True, "auth_basis": "anonymous_probe"}
    s = _one(build_report(_inventory(_route(DEBUG, "shadow")), POLICY, {f"endpoint:{DEBUG}": node}),
             DEBUG)["sensitive_data"]
    assert s["fields"] == ["internal_margin", "jwt_secret", "passport_no"]
    assert s["returned_to_anonymous_caller"] == ["jwt_secret"] and s["exposed"] is True


def test_only_shadow_and_zombie_kinds_are_reported():
    routes = (_route("GET /a", "documented_active", hits_window=5), _route("GET /b", "unknown"),
              _route("GET /c", "candidate_zombie"), _route("GET /d", "shadow"))
    rep = build_report(_inventory(*routes), POLICY)
    assert {e["endpoint"] for e in rep["endpoints"]} == {"GET /c", "GET /d"}


def test_a_label_change_between_versions_is_reported():
    prev = {"version": "v1.0.0", "label": "documented_active", "hits_window": 40, "deployment": "deployed"}
    v = _one(build_report(_inventory(_route(V0, "zombie", previous=prev, change="unchanged")), POLICY),
             V0)["versions"]
    assert v["label_changed"] and v["previous_label"] == "documented_active"
    assert v["previous_hits_window"] == 40


# ---------------------------------------------------------------- never a zombie without the evidence
@pytest.mark.parametrize(("telemetry", "route", "missing"), [
    ({**COMPLETE, "status": "partial"}, {}, "telemetry is partial"),
    ({**COMPLETE, "status": "insufficient"}, {}, "telemetry is insufficient"),
    (COMPLETE, {"deployment": "unknown"}, "not confirmed by a registry"),
    (COMPLETE, {"hits_window": 3}, "3 requests in the window"),
    (COMPLETE, {"documented": False}, "not documented"),
])
def test_a_zombie_claim_without_evidence_is_downgraded(telemetry, route, missing):
    rep = build_report(_inventory(_route(V0, "zombie", **route), telemetry=telemetry), POLICY)
    e = _one(rep, V0)
    assert e["label"] == "candidate_zombie" and any(missing in n for n in e["notes"])
    assert not [x for x in rep["endpoints"] if x["label"] == "zombie"]


def test_sufficient_evidence_keeps_the_zombie():
    assert zombie_evidence(_route(V0, "zombie"), COMPLETE) == []
    assert _one(build_report(_inventory(_route(V0, "zombie")), POLICY), V0)["label"] == "zombie"


# ---------------------------------------------------------------- the synthetic target
@pytest.fixture(scope="module")
def target(tmp_path_factory):
    amap, steps, f = published_inputs(tmp_path_factory.mktemp("report"))
    inp = InventoryInputs(amap, f["logs"], f["telemetry"], f["openapi"], f["routes"])
    return amap, steps, f, inp


def _graph_nodes(amap, steps, inv):
    return build_graph(Evidence(amap, inv.labels, steps), load_kg_policy()).nodes


def test_target_report_names_the_zombie_and_the_shadows(target):
    amap, steps, _, inp = target
    inv = build_inventory(inp, "v1.0.0")
    rep = build_report(inv.to_dict(), POLICY, _graph_nodes(amap, steps, inv))
    got = {e["endpoint"]: e for e in rep["endpoints"]}
    assert {k: e["label"] for k, e in got.items()} == {V0: "zombie", DEBUG: "shadow", WEBHOOK: "shadow"}
    assert got[DEBUG]["owner"]["team"] == "platform-sre" and got[V0]["owner"]["team"] == "bookings-team"
    assert got[V0]["recommendation"]["action"] == "decommission"
    assert got[V0]["last_seen"]["last_request"] < got[V0]["observation_window"]["start"]
    assert got[DEBUG]["last_seen"]["hits_window"] > 0
    assert got[DEBUG]["recommendation"]["action"] in ("restrict", "update")
    text = json.dumps(rep) + to_markdown(rep)
    assert PASSWORD not in text and "@acme.test" not in text and "BK-1001" not in text


@pytest.mark.parametrize("change", [{"telemetry_manifest": None}, {"logs": None, "telemetry_manifest": None},
                                    {"routes": None}])
def test_target_report_has_no_zombie_under_incomplete_evidence(target, change):
    amap, steps, _, inp = target
    inv = build_inventory(replace(inp, **change), "v1.0.0")
    rep = build_report(inv.to_dict(), POLICY, _graph_nodes(amap, steps, inv))
    assert not [e for e in rep["endpoints"] if e["label"] == "zombie"]
    v0 = [e for e in rep["endpoints"] if e["endpoint"] == V0]
    if inv.telemetry.status == "insufficient":
        assert not v0  # unknown: not reported as a zombie kind at all
    else:
        assert v0[0]["label"] == "candidate_zombie" and v0[0]["recommendation"]["action"] == "restrict"


# ---------------------------------------------------------------- inferred OpenAPI
def test_inferred_openapi_marks_confirmed_and_inferred(target):
    amap, steps, _, inp = target
    inv = build_inventory(inp, "v1.0.0")
    spec = emit_openapi(amap, inv.labels, "Inferred API", "v1.0.0", _graph_nodes(amap, steps, inv),
                        {e["endpoint"] for e in inv.excluded})
    assert spec["info"]["version"] == "inferred-v1.0.0"
    meta = spec["info"]["x-preflight"]
    assert meta["generated"] is True and meta["published"] is False
    assert "/_deploy" not in spec["paths"] and "/" not in spec["paths"]
    ops = [op for item in spec["paths"].values() for op in item.values()]
    for op in ops:
        assert op["x-preflight"]["existence"]["evidence"] in ("confirmed", "inferred")
        assert op["x-preflight"]["types"] == "inferred"
        for p in op["parameters"]:
            assert p["x-preflight-evidence"] in ("confirmed", "inferred")
        for r in op["responses"].values():
            assert r["x-preflight-evidence"] in ("confirmed", "inferred")
    search = spec["paths"]["/api/v1/search"]["get"]
    assert search["x-preflight"]["existence"]["evidence"] == "confirmed"
    assert {p["name"] for p in search["parameters"] if p["x-preflight-evidence"] == "confirmed"}
    pay = spec["paths"]["/api/v1/bookings/{booking_id}/pay"]["post"]
    assert pay["parameters"][0]["x-preflight-name"] == "inferred"
    assert spec["paths"]["/internal/debug/config"]["get"]["x-preflight"]["label"] == "shadow"
    text = json.dumps(spec)
    assert PASSWORD not in text and "@acme.test" not in text and "BK-1001" not in text


def test_bundle_only_operation_and_fields_are_inferred():
    amap = ApiMap()
    ep = amap.endpoint("POST", "/api/v1/things")
    ep.sources.add("js")
    ep.body_fields.update({"name": None})
    ep.query_params.setdefault("q", set())
    seen = amap.endpoint("POST", "/api/v1/seen")
    seen.sources.add("har")
    seen.body_fields.update({"amount": 12})
    seen.query_params.setdefault("page", set()).add("2")
    seen.statuses.add(201)
    seen.auth_seen = True
    spec = emit_openapi(amap, [])
    things = spec["paths"]["/api/v1/things"]["post"]
    assert things["x-preflight"]["existence"]["evidence"] == "inferred"
    assert things["parameters"][0]["x-preflight-evidence"] == "inferred"
    assert things["requestBody"]["content"]["application/json"]["schema"]["properties"]["name"][
        "x-preflight-evidence"] == "inferred"
    assert things["responses"]["default"]["x-preflight-evidence"] == "inferred"
    assert "security" not in things and things["x-preflight"]["auth"]["evidence"] == "unknown"
    s = spec["paths"]["/api/v1/seen"]["post"]
    assert s["x-preflight"]["existence"]["evidence"] == "confirmed"
    assert s["parameters"][0]["x-preflight-evidence"] == "confirmed"
    assert s["requestBody"]["content"]["application/json"]["schema"]["properties"]["amount"] == {
        "type": "integer", "x-preflight-evidence": "confirmed",
        "x-preflight-basis": "seen in a recorded request body"}
    assert s["security"] == [{"bearerAuth": []}] and s["x-preflight"]["auth"]["evidence"] == "inferred"
    assert "12" not in json.dumps(s["requestBody"])  # the type is kept, never the value


def test_a_probe_confirms_auth():
    amap = ApiMap()
    amap.endpoint("GET", "/api/v1/open").sources.add("har")
    nodes = {"endpoint:GET /api/v1/open": {"needs_auth": False, "auth_basis": "anonymous_probe"}}
    op = emit_openapi(amap, [], graph_nodes=nodes)["paths"]["/api/v1/open"]["get"]
    assert op["security"] == []
    assert op["x-preflight"]["auth"] == {"needs_login": False, "basis": "anonymous_probe",
                                         "evidence": "confirmed"}


def test_routes_known_only_from_published_docs_are_left_out(target):
    amap, _, _, inp = target
    lab = build_inventory(inp).labels[0]
    ghost = replace(lab, endpoint="GET /api/v1/only-in-docs", sources=("openapi",))
    assert "/api/v1/only-in-docs" not in emit_openapi(amap, [ghost])["paths"]


def test_probe_fields_count_even_when_no_other_response_was_seen():
    """On a later deploy only the carried probe evidence is left; it must still show the leak."""
    node = {"anonymous_fields": ["deploy_token", "jwt_secret"], "anonymous_access": True,
            "auth_basis": "anonymous_probe", "active_evidence_from": "v1.0.0"}
    rep = build_report(_inventory(_route(DEBUG, "shadow")), POLICY, {f"endpoint:{DEBUG}": node})
    s = _one(rep, DEBUG)["sensitive_data"]
    assert s["fields"] == ["deploy_token", "jwt_secret"]
    assert s["exposed"] is True and s["evidence"] == "confirmed"
    assert "probes from v1.0.0" in to_markdown(rep)  # old evidence is labelled with its version
