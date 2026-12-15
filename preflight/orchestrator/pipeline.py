"""Recon + inventory step: build the API map with no spec and label every endpoint."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from preflight.execution.client import ApiClient
from preflight.inventory.builder import Inventory, InventoryInputs, build_inventory
from preflight.inventory.classifier import Label
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.recon.api_map import ApiMap
from preflight.recon.har_parser import Step, add_to_map, load_steps
from preflight.recon.js_parser import add_js_to_map
from preflight.recon.logs import add_logs_to_map

from .config import Config

_SCRIPT = re.compile(r'<script[^>]+src="([^"]+)"')


@dataclass
class Recon:
    amap: ApiMap
    labels: list[Label]
    openapi: dict[str, Any]
    steps: list[Step]
    inventory: Inventory


def build_map(cfg: Config, client: ApiClient, version: str = "",
              previous: dict[str, Any] | None = None) -> Recon:
    """Fetch the front-end bundle through the gateway, read recorded journeys and logs, then build the
    inventory: classify every route and diff it against ``previous`` (the last deploy's inventory)."""
    amap = ApiMap()
    page = client.call("GET", "/", label="recon: index")
    for src in _SCRIPT.findall(page.raw):
        add_js_to_map(amap, client.call("GET", src, label=f"recon: {src}").raw)
    steps = load_steps(cfg.har)
    add_to_map(amap, steps)
    add_logs_to_map(amap, cfg.logs_90d)
    inv = build_inventory(InventoryInputs(amap, cfg.logs_90d, cfg.telemetry, cfg.openapi, cfg.routes,
                                          cfg.source_snapshot), version, previous)
    spec = emit_openapi(amap, inv.labels, "Inferred API", version,
                        excluded={e["endpoint"] for e in inv.excluded})
    return Recon(amap, inv.labels, spec, steps, inv)
