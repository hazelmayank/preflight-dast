"""What the API documentation says exists: an OpenAPI file if one is supplied, else the client surface.

OpenAPI is optional. Without it, the routes the front-end bundle calls and the recorded user journeys
use stand in as the documented surface, and the inventory says so. The file is untrusted input: it is
size-capped, only paths and methods are read, and nothing in it is followed or run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from preflight.recon.api_map import ApiMap
from preflight.recon.router_dump import normalize_route
from preflight.safety.files import read_file

MAX_BYTES = 5_000_000
MAX_OPERATIONS = 5000
CLIENT_SURFACE = {"js", "har"}
_VERBS = {"get", "post", "put", "patch", "delete"}
_PATH = re.compile(r"^/[A-Za-z0-9._~\-/{}:]*$")


class DocumentationError(ValueError):
    """The OpenAPI file is unreadable, too large or not an OpenAPI document."""


@dataclass(frozen=True)
class Documentation:
    source: str  # "openapi" | "client_surface"
    name: str  # file name, or what stood in for documentation
    title: str
    keys: frozenset[str]

    def summary(self) -> dict[str, object]:
        return {"source": self.source, "name": self.name, "title": self.title, "routes": len(self.keys)}


def load_openapi(path: Path | str) -> Documentation:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BYTES:
            raise DocumentationError(f"{p.name} is larger than {MAX_BYTES} bytes")
        text = read_file(p)
        data = yaml.safe_load(text) if p.suffix.lower() in (".yaml", ".yml") else json.loads(text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise DocumentationError(f"cannot read {p.name}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("openapi", data.get("swagger")), str):
        raise DocumentationError(f"{p.name} is not an OpenAPI document")
    paths = data.get("paths")
    if not isinstance(paths, dict):
        raise DocumentationError(f"{p.name} has no 'paths' object")
    keys: set[str] = set()
    for raw_path, ops in paths.items():
        if not (isinstance(raw_path, str) and _PATH.match(raw_path) and len(raw_path) <= 300):
            raise DocumentationError(f"bad path {str(raw_path)[:80]!r}")
        if not isinstance(ops, dict):
            raise DocumentationError(f"path {raw_path} is not an object")
        for verb in ops:
            if isinstance(verb, str) and verb.lower() in _VERBS:
                keys.add(f"{verb.upper()} {normalize_route(raw_path)}")
        if len(keys) > MAX_OPERATIONS:
            raise DocumentationError(f"more than {MAX_OPERATIONS} operations")
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    title = info.get("title") if isinstance(info.get("title"), str) else ""
    return Documentation("openapi", p.name, title[:120], frozenset(keys))


def client_surface(amap: ApiMap) -> Documentation:
    """Stand-in when no OpenAPI is supplied: what the front-end calls and the recorded journeys use."""
    keys = frozenset(k for k, e in amap.endpoints.items() if e.sources & CLIENT_SURFACE)
    return Documentation("client_surface", "front-end bundle and recorded journeys", "", keys)
