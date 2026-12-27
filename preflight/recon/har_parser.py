"""Parse recorded traffic (HAR) into API-map entries and replayable journey steps."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from preflight.safety.redaction import is_personal_key, is_sensitive_key

from .api_map import ApiMap, PathValues, json_type, learn_path_values, placeholder, templatize
from .profile import DEFAULT_PROFILE, TargetProfile, Who

_ROOT_URL = re.compile(r"^[a-z]+://[^/]+")
_CREATED_ID = re.compile(r"^(?:[A-Za-z]{1,5}-\d+|[A-Za-z]{1,3}\d+|[0-9a-f]{12,})$")


@dataclass
class Step:
    idx: int
    method: str
    path: str  # actual path as recorded, no query
    template: str
    query: dict[str, str]
    body: Any
    status: int
    resp: Any
    session: str | None  # login e-mail that owns this step
    role: str | None
    tenant_id: str | None
    has_auth: bool

    @property
    def key(self) -> str:
        return f"{self.method} {self.template}"


def _json(text: str | None) -> Any:
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


class HarError(ValueError):
    """The file is not a HAR this parser can use at all (too big, not JSON, no log.entries)."""


# Loading takes about 5.6x the file size in memory, and it happens twice per cycle: 32 MB peaks near
# 180 MB. The recorded journeys of the demo are 53 KB.
MAX_HAR_BYTES = 32_000_000


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _named(items: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(items, list) or not all(
            isinstance(i, dict) and isinstance(i.get("name"), str) and isinstance(i.get("value"), str)
            for i in items):
        raise ValueError(f"{what} must be a list of name/value strings")
    return items


def load_steps(har_path: Path | str, skipped: list[str] | None = None,
               profile: TargetProfile = DEFAULT_PROFILE,
               roles: Mapping[str, str] | None = None) -> list[Step]:
    """Read HAR entries in order and attribute each to the session that logged in before it. ``roles``: the
    role of each account (by login name) in the run config, used where the target does not state one.

    An entry that is not a well-formed request/response pair is left out, and why is added to
    ``skipped``; one bad entry never stops the run. ``Step.idx`` is the step's position in the list."""
    p = Path(har_path)
    try:
        size = p.stat().st_size
        if size > MAX_HAR_BYTES:
            raise HarError(f"{p}: {size:,} bytes is over the {MAX_HAR_BYTES:,}-byte limit for recorded "
                           "journeys; record fewer journeys or leave out response bodies")
        har = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # bad UTF-8 and bad JSON are ValueErrors
        if isinstance(exc, HarError):
            raise
        raise HarError(f"{p}: cannot read the HAR: {exc}") from exc
    entries = _obj(_obj(har).get("log")).get("entries")
    if not isinstance(entries, list):
        raise HarError(f"{p}: not a HAR file (no log.entries list)")
    steps: list[Step] = []
    session = role = tenant = None
    for i, entry in enumerate(entries):
        try:
            req, resp = entry["request"], entry["response"]
            method, url, status = req["method"], req["url"], resp["status"]
            if not (isinstance(method, str) and isinstance(url, str) and type(status) is int):
                raise ValueError("method and url must be strings and status an integer")
            query = {q["name"]: q["value"] for q in _named(req.get("queryString", []), "queryString")}
            has_auth = any(h["name"].lower() == "authorization"
                           for h in _named(req.get("headers", []), "headers"))
            body = _json(_obj(req.get("postData")).get("text"))
            rjson = _json(_obj(resp.get("content")).get("text"))
        except (KeyError, TypeError, ValueError) as exc:
            if skipped is not None:
                skipped.append(f"entry {i}: {type(exc).__name__}: {exc}"[:200])
            continue
        path = _ROOT_URL.sub("", url).split("?")[0]
        if profile.is_login(path) and status == 200 and isinstance(body, dict):
            session = body.get(profile.user_field)
            who = Who() if profile.identity_path else profile.who(rjson)
            role, tenant = who.role, who.tenant_id
        steps.append(Step(len(steps), method, path, "", query, body, status, rjson,
                          session, role, tenant, has_auth))
    if profile.identity_path:
        _identify(steps, profile)
    learned = path_values(steps)
    for s in steps:
        s.template = templatize(s.path, learned)
        s.role = s.role or (roles or {}).get(s.session or "")
    return steps


def _identify(steps: list[Step], profile: TargetProfile) -> None:
    """Fill in who each session is from its recorded call to the identity endpoint, wherever it comes."""
    known = {s.session: profile.who(s.resp) for s in steps
             if s.session and s.path == profile.identity_path and s.status == 200}
    for s in steps:
        if who := known.get(s.session):
            s.role, s.tenant_id = who.role, who.tenant_id


def _named_strings(obj: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """(value, field name) for the strings of a JSON body that could also be a path segment."""
    if isinstance(obj, str):
        if key and 0 < len(obj) <= 100 and "/" not in obj and not is_sensitive_key(key):
            yield obj, re.sub(r"\W+", "_", key).strip("_").lower() or "value"
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _named_strings(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _named_strings(v, key)


def path_values(steps: list[Step]) -> PathValues:
    named: dict[str, str] = {}
    for s in steps:
        for value, name in (*_named_strings(s.body), *_named_strings(s.resp)):
            named.setdefault(value, name)
    return learn_path_values((s.path for s in steps), named)


def top_level_fields(obj: Any, depth: int = 0) -> set[str]:
    """Field names of a response, looking into one wrapper list/dict (e.g. {"offers": [...]})."""
    found: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            found.add(k)
            if depth < 2 and isinstance(v, (dict, list)):
                found |= top_level_fields(v, depth + 1)
    elif isinstance(obj, list) and obj:
        found |= top_level_fields(obj[0], depth + 1)
    return found


def created_ids(steps: list[Step]) -> set[str]:
    """Ids that first appear in a POST response: resources the journey created."""
    seen_in_requests: set[str] = set()
    created: set[str] = set()

    def strings(o: Any):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for v in o.values():
                yield from strings(v)
        elif isinstance(o, list):
            for v in o:
                yield from strings(v)

    for s in steps:
        seen_in_requests |= {x for x in strings([s.body, s.path.split("/")]) if _CREATED_ID.match(x)}
        if s.method == "POST":
            created |= {x for x in strings(s.resp) if _CREATED_ID.match(x) and x not in seen_in_requests}
    return created


def add_to_map(amap: ApiMap, steps: list[Step]) -> None:
    amap.path_values = path_values(steps)
    for s in steps:
        ep = amap.endpoint(s.method, s.template)
        ep.sources.add("har")
        ep.statuses.add(s.status)
        ep.auth_seen |= s.has_auth
        if s.role:
            ep.roles_seen.add(s.role)
            ep.response_fields.setdefault(s.role, set()).update(top_level_fields(s.resp))
        if isinstance(s.resp, dict):  # names and JSON types of the top-level fields, for the OpenAPI schema
            types = ep.response_types.setdefault(s.status, {})
            for k, v in list(s.resp.items())[:100]:
                if v is not None:
                    types.setdefault(str(k), json_type(v))
        for k, v in s.query.items():  # a credential or personal value in a query is named, never kept
            values = ep.query_params.setdefault(k, set())
            if not (is_sensitive_key(k) or is_personal_key(k)):
                values.add(v)
        if isinstance(s.body, dict):
            for k, v in s.body.items():
                ep.body_fields.setdefault(k, placeholder(v))
        for tseg, aseg in zip(s.template.split("/"), s.path.split("/"), strict=False):
            if tseg.startswith("{"):
                ep.examples.setdefault(tseg[1:-1], set()).add(aseg)
    # journeys: ordered "METHOD template" per session, for the rule-discovery prompt
    by_session: dict[str, list[str]] = {}
    for s in steps:
        by_session.setdefault(s.session or "anonymous", []).append(f"{s.method} {s.template}")
    # The login e-mail identifies a session here but is personal data: the map names it by position.
    labels = {k: k if k == "anonymous" else f"session-{i}" for i, k in enumerate(by_session, 1)}
    amap.journeys = [{"session": labels[k], "role": next((x.role for x in steps if x.session == k), None),
                      "steps": v} for k, v in by_session.items()]
