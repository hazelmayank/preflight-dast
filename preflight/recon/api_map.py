"""The inferred API map: endpoints with parameters, response fields, examples and provenance.

Built with no spec from three sources: recorded traffic (HAR), the front-end JS bundle, and the
access logs. Paths are templated (``/bookings/BK-1001`` -> ``/bookings/{booking_id}``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from preflight.knowledge.naming import Reader

# Segments that look like ids but are not: API versions (v1), algorithm or encoding names (sha256, md5,
# utf8) and years (/reports/2026/summary names a period, not a record).
_NOT_ID = re.compile(r"^(?:v\d+|sha\d*|md\d|crc\d+|utf-?\d+|base\d+|(?:19|20)\d\d)$", re.IGNORECASE)
_ID_SEGMENT = re.compile(
    r"^(?:[A-Za-z]{1,5}-\d+|[A-Za-z]{1,3}\d+|\d+|[0-9a-f]{12,}|tok_[0-9a-f]+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
_PARAM = re.compile(r"\{[^}]+\}")
_VERSION = re.compile(r"^v(\d+)$")


def looks_like_id(value: str) -> bool:
    """True for a value recon would template as a path id (``BK-1001``, ``C3``, ``u2``, a UUID)."""
    return bool(_ID_SEGMENT.match(value)) and not _NOT_ID.match(value)


def id_shape(value: str) -> str:
    """``BK-1001`` -> ``BK-#``: ids of one kind share a shape, so a crawler can tell them apart."""
    return re.sub(r"\d+", "#", value)


def singular(word: str) -> str:
    word = word.lower()
    for suffix, rep in (("ies", "y"), ("ses", "s"), ("s", "")):
        if word.endswith(suffix) and len(word) > len(suffix) + 1:
            return word[: -len(suffix)] + rep
    return word


@dataclass(frozen=True)
class PathValues:
    """Path segments that are data although they do not look like an id (a user name, a book title), learned
    from recorded traffic by ``learn_path_values``."""

    names: dict[tuple[str, ...], str] = field(default_factory=dict)  # templated segments before it -> name
    values: frozenset[str] = frozenset()

    def name_for(self, before: list[str], segment: str) -> str | None:
        return self.names.get(tuple(before)) if segment in self.values else None


NO_VALUES = PathValues()


def learn_path_values(paths: Iterable[str], named: dict[str, str]) -> PathValues:
    """Find the places in ``paths`` that hold data. ``named``: string value -> the JSON field it was seen
    under in a recorded body.

    A segment counts as data when recorded traffic also carries it as the value of a field, and one place
    (same segments before it) held at least two such values: ``/users/v1/ann`` and ``/users/v1/bob`` with
    ``{"username": "ann"}`` give ``/users/v1/{username}``, while ``/users/v1/login`` stays as it is."""
    split = [p.split("?")[0].split("/") for p in sorted(set(paths))]
    names: dict[tuple[str, ...], str] = {}
    values: set[str] = set()
    for i in range(1, max(map(len, split), default=0)):
        places: dict[tuple[str, ...], set[str]] = {}
        for segs in split:
            if len(segs) > i and segs[i] in named and not looks_like_id(segs[i]):
                before = tuple(name_params(segs[:i], looks_like_id, PathValues(names, frozenset(values)))
                               .split("/"))
                places.setdefault(before, set()).add(segs[i])
        for before, seen in places.items():
            if len(seen) >= 2:
                fields = sorted(named[v] for v in seen)
                names[before] = max(fields, key=fields.count)
                values |= seen
    return PathValues(names, frozenset(values))


def name_params(segments: list[str], is_param, learned: PathValues = NO_VALUES) -> str:
    """Join path segments, naming each parameter after the segment before it: ``/bookings/{x}`` ->
    ``/bookings/{booking_id}``. A parameter that follows another one is named after the last plain
    segment with a number (``/files/{a}/{b}`` -> ``{file_id}``, ``{file_id_2}``), so no two share a name.
    A ``learned`` one is named after the field its values were seen in."""
    out: list[str] = []
    used: set[str] = set()
    base = "id"
    for seg in segments:
        data = learned.name_for(out, seg) if seg and out else None
        if not (data or (seg and out and is_param(seg))):
            out.append(seg)
            if seg:
                base = singular(seg) or "id"
            continue
        first = data or f"{base}_id"
        name, n = first, 2
        while name in used:
            name, n = f"{first}_{n}", n + 1
        used.add(name)
        out.append("{" + name + "}")
    return "/".join(out)


def templatize(path: str, learned: PathValues = NO_VALUES) -> str:
    """Replace id-like segments with ``{<previous segment singular>_id}``, and ``learned`` data values with
    the name of their field."""
    return name_params(path.split("?")[0].split("/"), looks_like_id, learned)


def normalize_js_template(path: str) -> str:
    """JS template literal ``/bookings/${id}/pay`` -> ``/bookings/{booking_id}/pay``."""
    return name_params(path.split("?")[0].split("/"), lambda s: "${" in s)


def placeholder(value: Any) -> Any:
    """A stand-in with the same JSON type as ``value``. The map keeps the shape of a request body, never
    its values: a recorded login holds a real password, and the map is saved and sent to the LLM."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return type(value)(0)
    if isinstance(value, str):
        return "0" if re.fullmatch(r"-?\d+(\.\d+)?", value) else "<string>"
    return [] if isinstance(value, list) else {}


def json_type(value: Any) -> str:
    """The JSON Schema type of a value from a response (a type only: the value is never kept)."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    return {float: "number", str: "string", list: "array", dict: "object"}.get(type(value), "string")


def path_params(template: str) -> list[str]:
    return [m[1:-1] for m in _PARAM.findall(template)]


def current_version(key: str, keys: set[str]) -> str | None:
    """The newest other version of an endpoint: ``GET /api/v0/x/{id}`` -> ``GET /api/v1/x/{id}``, or the
    unversioned route a versioned one replaced (``POST /webhooks/supplier/v1`` ->
    ``POST /webhooks/supplier``).
    """
    method, path = key.split(" ", 1)
    segs = path.split("/")
    for i, s in enumerate(segs):
        if m := _VERSION.match(s):
            newer = []
            for other in keys:
                om, op = other.split(" ", 1)
                os_ = op.split("/")
                same_rest = os_[:i] + os_[i + 1:] == segs[:i] + segs[i + 1:]
                if om == method and len(os_) == len(segs) and same_rest:
                    if (n := _VERSION.match(os_[i])) and int(n[1]) > int(m[1]):
                        newer.append((int(n[1]), other))
            if newer:
                return max(newer)[1]
            bare = f"{method} {'/'.join(segs[:i] + segs[i + 1:]) or '/'}"
            if i == len(segs) - 1 and bare in keys:
                return bare
            return None
    return None


def current_versions(keys: set[str] | list[str]) -> dict[str, str | None]:
    """``current_version`` of every key at once. Keys are grouped by what they share apart from their first
    version segment, so this costs about one pass over the keys instead of one pass per key."""
    groups: dict[tuple[str, int, int, tuple[str, ...]], list[tuple[int, str]]] = {}
    first: dict[str, tuple[int, int] | None] = {}  # key -> (index of its first version segment, version)
    for key in keys:
        method, path = key.split(" ", 1)
        segs = path.split("/")
        i = next((j for j, s in enumerate(segs) if _VERSION.match(s)), None)
        first[key] = None if i is None else (i, int(_VERSION.match(segs[i])[1]))
        if i is not None:
            groups.setdefault((method, len(segs), i, tuple(segs[:i] + segs[i + 1:])), []).append(
                (first[key][1], key))
    out: dict[str, str | None] = {}
    for key, where in first.items():
        if where is None:
            out[key] = None
            continue
        i, version = where
        method, path = key.split(" ", 1)
        segs = path.split("/")
        newer = [(n, other) for n, other in groups[(method, len(segs), i, tuple(segs[:i] + segs[i + 1:]))]
                 if n > version]
        if newer:
            out[key] = max(newer)[1]
            continue
        bare = f"{method} {'/'.join(segs[:i] + segs[i + 1:]) or '/'}"
        out[key] = bare if i == len(segs) - 1 and bare in keys else None
    return out


@dataclass
class Endpoint:
    method: str
    path: str
    sources: set[str] = field(default_factory=set)  # har | js | logs
    query_params: dict[str, set[str]] = field(default_factory=dict)  # name -> example values
    body_fields: dict[str, Any] = field(default_factory=dict)  # name -> placeholder of the same type
    response_fields: dict[str, set[str]] = field(default_factory=dict)  # role -> field names
    statuses: set[int] = field(default_factory=set)
    examples: dict[str, set[str]] = field(default_factory=dict)  # path param -> example ids
    auth_seen: bool = False
    roles_seen: set[str] = field(default_factory=set)
    response_types: dict[int, dict[str, str]] = field(default_factory=dict)  # status -> field -> JSON type

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method, "path": self.path, "sources": sorted(self.sources),
            "query_params": {k: sorted(v)[:3] for k, v in self.query_params.items()},
            "body_fields": self.body_fields,
            "response_fields": {r: sorted(f) for r, f in self.response_fields.items()},
            "statuses": sorted(self.statuses),
            "examples": {k: sorted(v)[:6] for k, v in self.examples.items()},
            "auth_seen": self.auth_seen, "roles_seen": sorted(self.roles_seen),
        }


class ApiMap:
    def __init__(self) -> None:
        self.endpoints: dict[str, Endpoint] = {}
        self.journeys: list[dict[str, Any]] = []
        self.path_values = NO_VALUES  # data values in paths, learned from the recorded journeys
        self.reader: Reader | None = None  # what each route stands for (preflight/knowledge/naming.py)

    def endpoint(self, method: str, path: str) -> Endpoint:
        key = f"{method.upper()} {path}"
        if key not in self.endpoints:
            self.endpoints[key] = Endpoint(method.upper(), path)
        return self.endpoints[key]

    def get(self, method: str, path: str) -> Endpoint | None:
        return self.endpoints.get(f"{method.upper()} {path}")

    def to_dict(self) -> dict[str, Any]:
        return {"endpoints": [{**e.to_dict(), **self._reads_as(e)}
                              for _, e in sorted(self.endpoints.items())],
                "journeys": self.journeys}

    def _reads_as(self, e: Endpoint) -> dict[str, str]:
        """The route of ours that ``e`` stands for, given only when its own name is another."""
        ours = self.reader.of(e.method, e.path).path if self.reader else e.path
        return {"reads_as": ours} if ours != e.path else {}

    def keys(self) -> set[str]:
        return set(self.endpoints)
