import shutil
import socket
from pathlib import Path

import pytest

from preflight.safety import ceiling, redaction

SAFETY = Path(__file__).resolve().parent.parent / "preflight" / "safety"


def free_port() -> int:
    """A free port from the block the hard ceiling reserves for throwaway test targets."""
    for port in ceiling.TEST_PORTS:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free port in the reserved test block")


@pytest.fixture(autouse=True)
def forget_learned_secrets():
    """The redactor remembers credentials for the whole process; keep tests independent."""
    redaction.forget_all()
    yield


@pytest.fixture
def policy(tmp_path):
    """Writable copies of the policy files, so tests can tamper without touching the repo."""
    d = tmp_path / "policy"
    d.mkdir()
    for name in ("scope.yaml", "limits.yaml", "reserved_actions.yaml"):
        shutil.copy(SAFETY / name, d / name)
    return d


@pytest.fixture(scope="session")
def api_map_dict(tmp_path_factory):
    """The API map rebuilt with no spec: HAR + JS bundle + 90-day logs of the synthetic target."""
    import json
    import random

    from fastapi.testclient import TestClient

    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps
    from preflight.recon.js_parser import add_js_to_map
    from preflight.recon.logs import add_logs_to_map
    from target import gen_data
    from target.app import app

    d = tmp_path_factory.mktemp("map")
    (d / "j.har").write_text(json.dumps(gen_data.journeys()))
    rows = gen_data.access_logs(90, random.Random(20261119))
    (d / "l.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    amap = ApiMap()
    with TestClient(app) as c:
        add_js_to_map(amap, c.get("/static/app.js").text)
    add_to_map(amap, load_steps(d / "j.har"))
    add_logs_to_map(amap, d / "l.jsonl")
    return amap.to_dict()


def published_inputs(d: Path):
    """Write what the synthetic target's deploy publishes into ``d`` and rebuild the API map from it.

    Returns (api map, HAR steps, files) where files names the HAR, the 90-day log, its export manifest,
    the route table and the published OpenAPI.
    """
    import json
    import random

    from fastapi.testclient import TestClient

    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import add_to_map, load_steps
    from preflight.recon.js_parser import add_js_to_map
    from preflight.recon.logs import add_logs_to_map
    from target import gen_data
    from target.app import app

    files = {"har": d / "j.har", "logs": d / "l90.jsonl", "logs_30d": d / "l30.jsonl",
             "telemetry": d / "telemetry.json", "routes": d / "routes.json", "openapi": d / "openapi.json"}
    rows = gen_data.access_logs(90, random.Random(20261119))
    files["har"].write_text(json.dumps(gen_data.journeys()))
    files["logs"].write_text("\n".join(json.dumps(r) for r in rows))
    files["logs_30d"].write_text("\n".join(json.dumps(r) for r in rows if r["ts"] >= "2026-10-20"))
    files["telemetry"].write_text(json.dumps(gen_data.telemetry_manifest()))
    files["routes"].write_text(json.dumps(gen_data.router_dump()))
    files["openapi"].write_text(json.dumps(gen_data.published_openapi()))
    amap = ApiMap()
    with TestClient(app) as c:
        add_js_to_map(amap, c.get("/static/app.js").text)
    steps = load_steps(files["har"])
    add_to_map(amap, steps)
    add_logs_to_map(amap, files["logs"])
    return amap, steps, files
