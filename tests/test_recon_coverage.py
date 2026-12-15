"""With no spec, recon must rebuild >=90% of the target's routes and label zombie/shadow correctly."""

import re

import pytest

from preflight.inventory.builder import InventoryInputs, build_inventory
from preflight.inventory.openapi_emitter import emit_openapi
from target import gen_data
from tests.conftest import published_inputs

META = {"/", "/_version", "/_deploy", "/static/app.js"}  # not part of the business API


def _norm(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", path)


def _truth() -> set[str]:
    # flat_routes also lists routes added with include_router, which app.routes hides in FastAPI 0.141
    return {f"{m} {_norm(p)}" for m, p, _ in gen_data.flat_routes() if p not in META}


@pytest.fixture(scope="module")
def recon(tmp_path_factory):
    amap, _, f = published_inputs(tmp_path_factory.mktemp("recon"))
    inv = build_inventory(InventoryInputs(amap, f["logs"], f["telemetry"], f["openapi"], f["routes"]))
    return amap, {x.endpoint: x.label for x in inv.labels}


def test_recon_rebuilds_at_least_90_percent_of_routes(recon):
    amap, _ = recon
    found = {_norm_key(k) for k in amap.endpoints}
    truth = _truth()
    coverage = len(truth & found) / len(truth)
    assert coverage >= 0.9, f"coverage {coverage:.0%}; missing {sorted(truth - found)}"


def _norm_key(key: str) -> str:
    method, path = key.split(" ", 1)
    return f"{method} {_norm(path)}"


def test_zombie_and_shadow_routes_are_labelled(recon):
    _, labels = recon
    assert labels["GET /api/v0/bookings/{booking_id}"] == "zombie"
    assert labels["GET /internal/debug/config"] == "shadow"
    assert labels["POST /webhooks/supplier"] == "shadow"
    assert labels["GET /api/v1/search"] == "documented_active"
    assert labels["POST /api/v1/bookings/{booking_id}/pay"] == "documented_active"


def test_only_legacy_and_internal_routes_are_not_active(recon):
    _, labels = recon
    odd = {k for k, v in labels.items() if v != "documented_active"}
    assert odd == {"GET /api/v0/bookings/{booking_id}", "GET /internal/debug/config",
                   "POST /webhooks/supplier"}


def test_openapi_emitted_from_map(recon):
    amap, _ = recon
    labels = build_inventory(InventoryInputs(amap)).labels  # no logs, no docs, no registry
    spec = emit_openapi(amap, labels)
    assert spec["openapi"].startswith("3.") and "/api/v1/search" in spec["paths"]
    assert "x-preflight" in spec["paths"]["/api/v1/search"]["get"]
