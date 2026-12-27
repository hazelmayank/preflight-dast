"""Read a route that has other names as the route of ours it stands for (``naming.yaml``).

``/rest/v1/reservations/{reservation_id}/credit-notes`` reads as
``/api/v1/bookings/{booking_id}/refunds``, so one set of rules, checks and owner rules serves apps that name
things differently. Everything here is evidence the agent already has: the route's words, the ids in recorded
traffic, and the fields a route takes and returns. Pure code, no I/O. A reading never reaches the gateway:
requests always go to the real route.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from preflight.recon.api_map import ApiMap, Endpoint, looks_like_id, name_params, path_params, singular
from preflight.recon.har_parser import Step
from preflight.safety.files import read_file

NAMING_PATH = Path(__file__).with_name("naming.yaml")
_VERSION = re.compile(r"^v\d+$")
_STATE = re.compile(r"^(status|state)$", re.IGNORECASE)
_ROUTE = re.compile(r"(GET|POST|PUT|PATCH|DELETE)(\|(POST|PUT|PATCH|DELETE))* (/([a-z-]+|\{id\}))+")


class NamingError(ValueError):
    """naming.yaml is missing or malformed."""


def _norm(segment: str) -> str:
    """``CreditNotes``, ``credit_notes`` -> ``credit-note``: one spelling per word."""
    return singular(re.sub(r"(?<=[a-z0-9])(?=[A-Z])|_", "-", segment).lower())


class Shape(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    route: str = Field(pattern=r"^(GET|POST|PUT|PATCH|DELETE) (/([a-z-]+|\{id\}))+$")
    takes: tuple[str, ...] | None = None
    only: bool = False
    returns: tuple[str, ...] = ()
    returns_only: str | None = None
    not_returns: tuple[str, ...] = ()
    becomes: str | None = None
    query: str | None = None
    signed_in: bool | None = None
    new_record: bool = False

    @field_validator("takes", "returns", "not_returns", "returns_only", "becomes", "query")
    @classmethod
    def _regexes(cls, v: Any) -> Any:
        for x in (v if isinstance(v, tuple) else [v] if v is not None else []):
            try:
                re.compile(x)
            except re.error as exc:
                raise ValueError(f"bad regex {x!r}: {exc}") from exc
        return v

    @property
    def method(self) -> str:
        return self.route.split(" ", 1)[0]

    @property
    def path(self) -> str:
        return self.route.split(" ", 1)[1]


class Naming(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    roots: frozenset[str]
    outside: frozenset[str]
    words: dict[str, tuple[str, ...]]
    routes: dict[str, str]  # "METHOD /path" -> what it is for: all a model may name
    shapes: tuple[Shape, ...]

    @model_validator(mode="after")
    def _one_meaning(self) -> Naming:
        ours, seen = {_norm(w) for w in self.words}, {}
        for word, others in self.words.items():
            for other in others:
                if _norm(other) in ours or seen.setdefault(_norm(other), word) != word:
                    raise ValueError(f"{other!r} is listed for {word!r} and already means something else")
        for route in (*(s.route for s in self.shapes), *self.routes):
            if not _ROUTE.fullmatch(route):
                raise ValueError(f"not a route: {route!r}")
            if unknown := {x for x in route.split(" ")[1].split("/") if x and x != "{id}"} - set(self.words):
                raise ValueError(f"{route} uses {sorted(unknown)}, which are not under words")
        return self

    def word(self, segment: str) -> str | None:
        """Our word for a path segment, or None when no list names it."""
        if segment in self.words:
            return segment
        n = _norm(segment)
        return next((w for w in self.words if _norm(w) == n), None) or next(
            (w for w, others in self.words.items() if n in map(_norm, others)), None)


def load_naming(path: Path | str = NAMING_PATH) -> Naming:
    try:
        return Naming.model_validate(yaml.safe_load(read_file(Path(path))))
    except (OSError, yaml.YAMLError, ValidationError, TypeError) as exc:
        raise NamingError(f"{Path(path).name} is invalid: {exc}") from exc


@dataclass(frozen=True)
class Reading:
    path: str  # our template for the route; the route's own when nothing is known about it
    how: str = "name"  # name: our words or a listed synonym | data, shape, model: a person confirms
    why: str = ""
    params: Mapping[str, str] = field(default_factory=dict)  # our parameter name -> the route's own

    @property
    def inferred(self) -> bool:
        return self.how != "name"


class Reader:
    """Reads any route of one app. What it learned from the app's traffic and map is kept, so a route that
    only the router dump declares is read the same way as a mapped one."""

    def __init__(self, amap: ApiMap, steps: Iterable[Step], naming: Naming, login_path: str = ""):
        self.amap, self.naming, self.login_path = amap, naming, login_path
        steps = [s for s in steps if s.status < 400]
        self.recorded: dict[str, list[Step]] = {}
        for s in steps:
            self.recorded.setdefault(f"{s.method} {s.template}", []).append(s)
        self.nouns = learn_nouns(amap, steps, naming)
        firsts = Counter(m[1] for e in amap.endpoints.values()
                         if (m := re.match(r"/([^/{]+)/v\d+/", e.path)))
        self.roots = naming.roots | {s for s, n in firsts.items() if 2 * n >= len(amap.endpoints)}
        self._read: dict[str, Reading] = {}

    def of(self, method: str, path: str) -> Reading:
        """What ``path`` stands for: our template for it, or the path itself when nothing is known."""
        key = f"{method} {path}"
        if key not in self._read:
            self._read[key] = self._reading(method, path, self.amap.endpoints.get(key))
        return self._read[key]

    def unread(self) -> list[str]:
        """The mapped routes with a word nobody here knows: what a model may be asked about."""
        out = []
        for key, e in sorted(self.amap.endpoints.items()):
            segs = self.of(e.method, e.path).path.split("/")[1:]
            words = [s for s in segs if s and not s.startswith("{") and not _VERSION.match(s)]
            if not e.path.startswith("/_") and any(self.naming.word(s) is None and s not in self.roots
                                                   for s in words):
                out.append(key)
        return out

    def accept(self, key: str, means: str, why: str) -> Reading:
        """Take a model's word for what an unread route is, if it can be that route at all. Raises ValueError
        with the reason when it cannot."""
        if key not in self.unread():
            raise ValueError("not one of the routes that were asked about")
        if means not in self.naming.routes:
            raise ValueError(f"{means!r} is not a route it may name")
        method, _, path = key.partition(" ")
        methods, _, ours = means.partition(" ")
        if method not in methods.split("|"):
            raise ValueError(f"{means} is not a {method} route")
        have, want = path_params(path), ours.count("{id}")
        if len(have) < want or bool(have) != bool(want) or path.endswith("}") != ours.endswith("}"):
            raise ValueError(f"the ids in {path} do not fit {ours}")
        words = ours.strip("/").split("/")
        if words[0] not in self.naming.outside:
            words = ["api", _version(path), *words]
        self._read[key] = self._made(path, ["", *words], "model", why)
        return self._read[key]

    def _reading(self, method: str, path: str, e: Endpoint | None) -> Reading:
        words, how, why = _by_words(path, self.naming, self.nouns, self.roots)
        if self.login_path and method == "POST" and path == self.login_path:
            words, how, why = ["", "api", _version(path), "auth", "login"], "name", "the configured login"
        elif e and not any(s.method == method and _shape_of(words) == s.path for s in self.naming.shapes):
            seen = self.recorded.get(e.key, [])
            fits = sorted({s.path for s in self.naming.shapes if _fits(s, e, seen)})
            if len(fits) == 1:
                words = ["", "api", _version(path), *fits[0].strip("/").split("/")]
                how, why = "shape", "its fields and answers are those of " + fits[0]
            elif fits:
                why = "could be " + " or ".join(fits)
        return self._made(path, words, how, why)

    @staticmethod
    def _made(path: str, words: list[str], how: str, why: str) -> Reading:
        ours = name_params(words, lambda s: s.startswith("{"))
        # paired from the end: a route may have more ids in front than ours has
        params = dict(zip(reversed(path_params(ours)), reversed(path_params(path)), strict=False))
        return Reading(ours, how if ours != path else "name", why, params)


def read_routes(amap: ApiMap, steps: Iterable[Step], naming: Naming, login_path: str = ""
                ) -> dict[str, Reading]:
    """What every route of the map stands for. Keys are ``METHOD /template``."""
    reader = Reader(amap, steps, naming, login_path)
    return {key: reader.of(e.method, e.path) for key, e in amap.endpoints.items()}


def _version(path: str) -> str:
    return next((s for s in path.split("/") if _VERSION.match(s)), "v1")


def _shape_of(words: list[str]) -> str:
    """``/api/v1/bookings/{x}/pay`` -> ``/bookings/{id}/pay``."""
    return "/" + "/".join("{id}" if s.startswith("{") else s for s in words[3:])


def _by_words(path: str, naming: Naming, nouns: Mapping[str, str], roots: Set[str]
              ) -> tuple[list[str], str, str]:
    segs = path.split("/")[1:]
    version = _version(path)
    rest = [s for i, s in enumerate(segs) if not (_VERSION.match(s) and i < 3 and i < len(segs) - 1)]
    root = bool(rest) and rest[0] in roots
    rest = rest[1:] if root else rest
    out, how, why, known = [], "name", "", 0
    for i, s in enumerate(rest):
        if s.startswith("{"):
            out.append(s)
            continue
        learned = nouns.get(s) if i + 1 < len(rest) and rest[i + 1].startswith("{") or s in nouns else None
        ours = s if s in naming.words else learned or naming.word(s)
        if ours and ours == learned and naming.word(s) != ours:
            how, why = "data", f"recorded ids show that {s} are {ours}"
        known += ours is not None
        out.append(ours or s)
    if not known:  # nothing in this path means anything to us
        return path.split("/"), "name", ""
    if out[0] in naming.outside and not root:
        return ["", *_restore(segs, out)], how, why
    return ["", "api", version, *out], how, why


def _restore(segs: list[str], out: list[str]) -> list[str]:
    """Put a version segment back where it was (``/webhooks/supplier/v1``)."""
    words = iter(out)
    return [s if _VERSION.match(s) else next(words) for s in segs]


# -- 2. what recorded ids say about a collection -----------------------------------------------------------
def learn_nouns(amap: ApiMap, steps: Iterable[Step], naming: Naming) -> dict[str, str]:
    """Collection segment -> our word, where the ids under it are recorded as ``<our word>_id`` (or as the
    ``id`` of a ``<our word>`` object) and nothing else as often."""
    named: dict[str, Counter[str]] = {}  # id value -> what bodies call the thing it identifies
    for s in steps:
        for body in (s.body, s.resp):
            _names_of_ids(body, "", named)
    votes: dict[str, Counter[str]] = {}
    for e in amap.endpoints.values():
        segs = e.path.split("/")
        for before, seg in zip(segs, segs[1:], strict=False):
            if seg.startswith("{") and before and not before.startswith("{"):
                for value in e.examples.get(seg[1:-1], ()):
                    votes.setdefault(before, Counter()).update(named.get(value, ()))
    out = {}
    for segment, count in votes.items():
        ranked = [(naming.word(noun), n) for noun, n in count.most_common(2)]
        if ranked and ranked[0][0] and (len(ranked) == 1 or ranked[0][1] > ranked[1][1]):
            out[segment] = ranked[0][0]
    return out


def _names_of_ids(obj: Any, holder: str, named: dict[str, Counter[str]]) -> None:
    if isinstance(obj, list):
        for x in obj[:50]:
            _names_of_ids(x, holder, named)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict | list):
                _names_of_ids(v, singular(str(k)), named)
            elif isinstance(v, str) and looks_like_id(v):
                noun = holder if k == "id" else str(k)[:-3] if str(k).endswith("_id") else ""
                if noun:
                    named.setdefault(v, Counter())[noun] = 1


# -- 3. what a route takes, returns and changes -----------------------------------------------------------
def _fits(s: Shape, e: Endpoint, seen: list[Step]) -> bool:
    segs = e.path.split("/")
    under_id = len(segs) > 2 and segs[-2].startswith("{") and not segs[-1].startswith("{")
    if s.method != e.method or segs[-1].startswith("{") or under_id != ("{id}/" in s.path):
        return False
    body, answers = list(e.body_fields), [r for x in seen for r in _keys(x.resp)]

    def has(pattern: str, names: Iterable[str]) -> bool:
        return any(re.search(pattern, n, re.IGNORECASE) for n in names)

    if s.takes is not None:
        if not all(has(p, body) for p in s.takes):
            return False
        if s.only and any(not any(re.search(p, b, re.IGNORECASE) for p in s.takes) for b in body):
            return False
    if s.query is not None and not has(s.query, e.query_params):
        return False
    if s.signed_in is not None and (not seen or any(x.has_auth != s.signed_in for x in seen)):
        return False
    if not all(has(p, answers) for p in s.returns) or any(has(p, answers) for p in s.not_returns):
        return False
    if s.returns_only is not None and (not answers or any(not has(s.returns_only, [a]) for a in answers)):
        return False
    if s.becomes is not None and not any(
            _STATE.match(str(k)) and isinstance(v, str) and re.search(s.becomes, v, re.IGNORECASE)
            for x in seen if isinstance(x.resp, dict) for k, v in x.resp.items()):
        return False
    return not s.new_record or any(isinstance(x.resp, dict) and isinstance(x.resp.get("id"), str)
                                   and x.resp["id"] not in x.path for x in seen)


def _keys(resp: Any) -> list[str]:
    return [str(k) for k in resp] if isinstance(resp, dict) else []
