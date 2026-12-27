"""The same synthetic app under other route names, to measure how much the agent leans on ours.

A dialect renames routes and nothing else: the handlers, the planted bugs, the fields and the data stay. The
old names are gone (404), and everything the agent is given (the recorded journeys, the access logs, the
router dump, the front-end bundle and the inventory fixtures) uses the new ones.

    PREFLIGHT_TARGET_DIALECT=synonyms python -m uvicorn target.dialects:app --port 8000

* ``prefix``    only the API prefix differs: ``/api/v1/bookings`` is ``/rest/v1/bookings``.
* ``synonyms``  other words for the same things as well: ``/rest/v1/reservations/{id}/credit-notes``.
* a path to a JSON file ``{"GET /api/v1/me": "/x/whoami", ...}``: names somebody else chose. Every route that
  the file leaves out keeps its name, and a renamed one keeps its parameters, in order.

``prefix`` and ``synonyms`` were written by the people who wrote the agent, so they are for development. A
file made after the agent is frozen is the held-out measurement (bench/twin.py).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import gen_data
from .app import app as original

ENV = "PREFLIGHT_TARGET_DIALECT"
_PARAM = re.compile(r"\{[^}]+\}")
HARNESS = ("/_", "/static/")  # test infrastructure and the web page: not part of the API, never renamed

SYNONYMS = {
    "bookings": "reservations", "refunds": "credit-notes", "pay": "settle", "cancel": "void",
    "holds": "blocks", "rebook": "reschedule", "coupon": "promo-code", "ticket": "issue",
    "search": "availability", "invoices": "bills", "customers": "travellers",
    "documents": "attachments", "users": "staff",
    "tenants": "agencies", "wallet": "funds", "payouts": "withdrawals", "auth": "session", "login": "sign-in",
    "logout": "sign-out", "me": "whoami", "password-reset": "forgot-password", "request": "start",
    "confirm": "complete", "step-up": "reauthenticate", "password": "passcode", "email": "mail-address",
    "agency": "company", "partner": "affiliate", "token": "access-key", "templates": "layouts",
    "suppliers": "vendors", "test-connection": "ping", "webhooks": "callbacks", "supplier": "vendor",
    "continue": "forward", "notices": "announcements", "admin": "backoffice", "internal": "private",
    "debug": "diagnostics", "config": "settings", "pnr": "record-locators",
}


class Dialect:
    """``routes``: "METHOD /original/{id}" -> the new path template."""

    def __init__(self, name: str, routes: dict[str, str]):
        self.name = name
        known = {f"{m} {p}" for m, p, _ in gen_data.flat_routes() if not p.startswith(HARNESS) and p != "/"}
        if unknown := set(routes) - known:
            raise ValueError(f"dialect {name}: not routes of the app: {sorted(unknown)}")
        self.routes = {k: routes.get(k, k.split(" ", 1)[1]) for k in sorted(known)}
        taken: dict[str, str] = {}
        for key, new in self.routes.items():
            method, old = key.split(" ", 1)
            if not re.fullmatch(r"(/([A-Za-z0-9._~-]+|\{[A-Za-z0-9_]+\}))+", new) or new.startswith(HARNESS):
                raise ValueError(f"dialect {name}: not a route: {new!r}")
            if len(_PARAM.findall(new)) != len(_PARAM.findall(old)):
                raise ValueError(f"dialect {name}: {new} needs the parameters of {old}")
            shape = f"{method} {_PARAM.sub('{}', new)}"
            if shape in taken:
                raise ValueError(f"dialect {name}: {taken[shape]} and {key} would both be {shape}")
            taken[shape] = key
        # a plain segment beats a parameter, as in every router: /bookings/latest before /bookings/{id}
        pairs = sorted(((k.split(" ", 1)[0], k.split(" ", 1)[1], new) for k, new in self.routes.items()),
                       key=lambda t: (len(_PARAM.findall(t[2])), t))
        self._forward = [(m, _regex(old), new) for m, old, new in
                         sorted(pairs, key=lambda t: (len(_PARAM.findall(t[1])), t))]
        self._back = [(m, _regex(new), old) for m, old, new in pairs]

    def new(self, method: str, path: str) -> str:
        """An original path or template under its new name. ``method`` "*" takes the first that fits."""
        return self._translate(self._forward, method, path) or path

    def old(self, method: str, path: str) -> str | None:
        """The original path behind a request, or None when the renamed app has no such route."""
        if path == "/" or path.startswith(HARNESS):
            return path
        return self._translate(self._back, method, path)

    def allowed(self, path: str) -> list[str]:
        return sorted({m for m, rx, _ in self._back if rx.fullmatch(path)})

    @staticmethod
    def _translate(table: list[tuple[str, re.Pattern[str], str]], method: str, path: str) -> str | None:
        bare, _, query = path.partition("?")
        for m, rx, to in table:
            if method in ("*", m) and (hit := rx.fullmatch(bare)):
                values = iter(hit.groups())
                return _PARAM.sub(lambda _: next(values), to) + (f"?{query}" if query else "")  # noqa: B023
        return None


def _regex(template: str) -> re.Pattern[str]:
    return re.compile("".join("([^/]+)" if p.startswith("{") else re.escape(p)
                              for p in re.split(r"(\{[^}]+\})", template)))


def _by_words(name: str, words: dict[str, str]) -> Dialect:
    routes = {}
    for m, p, _ in gen_data.flat_routes():
        if not p.startswith(HARNESS) and p != "/":
            segs = ["rest" if i == 1 and s == "api" else words.get(s, s) for i, s in enumerate(p.split("/"))]
            routes[f"{m} {p}"] = "/".join(segs)
    return Dialect(name, routes)


def load(name: str) -> Dialect:
    if name in ("", "own"):
        return Dialect("own", {})
    if name == "prefix":
        return _by_words(name, {})
    if name == "synonyms":
        return _by_words(name, SYNONYMS)
    return Dialect(Path(name).stem, json.loads(Path(name).read_text(encoding="utf-8")))


# -- the renamed app ----------------------------------------------------------------------------------------
class Renamed:
    """ASGI wrapper: a request for a new name reaches the original handler; anything else is a 404."""

    def __init__(self, app: Any, dialect: Dialect):
        self.app, self.dialect = app, dialect

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path, method = scope["path"], scope["method"]
        if path == "/static/app.js" or path.startswith("/static/mobile/"):
            return await self._bundle(scope, receive, send)
        old = self.dialect.old(method, path)
        if old is None:  # OPTIONS, or a method this route does not have: let the original router answer
            allowed = self.dialect.allowed(path)
            old = self.dialect.old(allowed[0], path) if allowed else f"/_no-such-route{path}"
        await self.app({**scope, "path": old, "raw_path": old.encode()}, receive, send)

    async def _bundle(self, scope: dict, receive: Callable, send: Callable) -> None:
        start: dict = {}
        body = b""

        async def collect(message: dict) -> None:
            nonlocal start, body
            if message["type"] == "http.response.start":
                start = message
            else:
                body += message.get("body", b"")

        await self.app(scope, receive, collect)
        text = bundle(self.dialect, body.decode()).encode()
        headers = [(k, v) for k, v in start["headers"] if k.lower() != b"content-length"]
        await send({**start, "headers": [*headers, (b"content-length", str(len(text)).encode())]})
        await send({"type": "http.response.body", "body": text})


def bundle(d: Dialect, js: str) -> str:
    """The front-end bundle under the new names. Its exported function names are ours too (``refund``), so
    they become ``f1``, ``f2``, ... as a minifier would leave them."""
    prefix = m.group(1) if (m := re.search(r'const API = "([^"]*)"', js)) else ""
    js = js.replace(f'const API = "{prefix}"', 'const API = ""')

    def helper(m: re.Match[str]) -> str:
        method, quote, path = m.group(1), m.group(2), m.group(3)
        holes = re.findall(r"\$\{\w+\}", path.partition("?")[0])
        plain = re.sub(r"\$\{\w+\}", "0hole", path.partition("?")[0])  # a value the templates can carry
        out = d.new(method, prefix + plain)
        for h in holes:
            out = out.replace("0hole", h, 1)
        query = path.partition("?")[2]
        return f'call("{method}", {quote}{out}{"?" + query if query else ""}{quote}'

    js = re.sub(r'call\("(\w+)", ([`"])([^`"]+)\2', helper, js)
    js = re.sub(r'fetch\("(/[^"]+)", \{method: "(\w+)"', lambda m: f'fetch("{d.new(m[2], m[1])}", '
                f'{{method: "{m[2]}"', js)
    count = iter(range(1, 1000))
    return re.sub(r"export const \w+ = (?=\()", lambda _: f"export const f{next(count)} = ", js)


# -- what the agent is given --------------------------------------------------------------------------------
def translate(d: Dialect, value: Any) -> Any:
    """Every path, URL and "METHOD /path" in a JSON or YAML document, under its new name."""
    if isinstance(value, dict):
        method = str(value.get("method", "*")).upper()
        return {_text(d, "*", k) if isinstance(k, str) else k:
                (_text(d, method, v) if isinstance(v, str) else translate(d, v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_text(d, "*", v) if isinstance(v, str) else translate(d, v) for v in value]
    return value


def _text(d: Dialect, method: str, text: str) -> str:
    if m := re.fullmatch(r"(https?://[^/\s]+)(/\S*)", text):
        return m[1] + d.new(method, m[2])
    if m := re.fullmatch(r"(GET|POST|PUT|PATCH|DELETE) (/\S*)", text):
        return f"{m[1]} {d.new(m[1], m[2])}"
    if re.fullmatch(r"/\S*", text):
        found = d.new(method, re.sub(r":(\w+)", r"{\1}", text))
        return found if found != text else _prefix(d, text)
    return text


def _prefix(d: Dialect, text: str) -> str:
    """A path that is a prefix of routes (``/api/v1/`` in a gateway config): the prefix its routes have now,
    when they all agree on one."""
    slash = text.endswith("/")
    depth = len(text.strip("/").split("/"))
    if text == "/" or text.startswith(HARNESS):
        return text
    now = {"/".join(new.split("/")[:depth + 1]) for k, new in d.routes.items()
           if (k.split(" ", 1)[1] + "/").startswith(text.rstrip("/") + "/")}
    return now.pop() + ("/" if slash else "") if len(now) == 1 else text


app = Renamed(original, load(os.environ.get(ENV, "")))
