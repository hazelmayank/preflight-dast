"""Extract API calls from a front-end JS bundle without a JS engine.

Recognises the common shapes, with the path written out, joined with ``+`` or in a template literal:
  helper("METHOD", "/path", {a, b})                  e.g. call("POST", "/x", {email, password})
  fetch("/path") and fetch(path, {method: "METHOD", body: JSON.stringify({a, b})})
  axios.get("/path"), axios({method, url, data}) and the same on ``const http = axios.create({baseURL})``
Paths may use constants the bundle defines: ``const API = "/api/v1"``, ``const BOOKINGS = API + "/bookings"``
and ``const ROUTES = {bookings: "/bookings", booking: (id) => `/bookings/${id}`}``.

A call is kept only when its method and path can be read for certain. A path that comes from a variable, an
option object that is not written out, or a constant that has two values is left out, never guessed: a false
endpoint would be tested and reported. Real minifiers rename and inline more than this reader follows; that
is a known limit.
"""

from __future__ import annotations

import hashlib
import re

from .api_map import ApiMap, normalize_js_template

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MAX_CALL = 4000  # characters read for one call's arguments or one constant
_NAME = r"[A-Za-z_$][\w$]*"
_PREFIX = re.compile(r"""(?:const|let|var)\s+API\w*\s*=\s*["'`]([^"'`]+)["'`]""")
_HELPER = re.compile(rf"""(\w+)(\()\s*["'](?:{"|".join(METHODS)})["']\s*,""")
_FETCH = re.compile(r"(?<![\w$.])(?:(?:window|self|globalThis)\.)?fetch(\()")
_AXIOS_CREATE = re.compile(rf"(?<![\w$.])({_NAME})\s*=\s*axios\.create(\()")
_AXIOS_DEFAULT = re.compile(r"axios\.defaults\.baseURL\s*=\s*([^;,\n]+)")
_DECLARED = rf"(?:(?:const|let|var)\s+|,\s*)({_NAME})\s*=\s*"
# a constant that is a path, or is put together from another constant: "/x", `${API}/x`, API + "/x"
_CONST = re.compile(_DECLARED + rf"""(?=["'`]/|`\$\{{|{_NAME}(?:\.{_NAME})*\s*\+\s*["'`])""")
# an object of paths; its first entry shows whether it is one
_ROUTES = re.compile(_DECLARED + rf"""(?:Object\.freeze\(\s*)?(\{{)(?=\s*["']?[\w$]+["']?\s*:\s*"""
                     rf"""(?:\([\w$,\s]*\)\s*=>\s*|{_NAME}\s*=>\s*)?(?:["'`]/|`\$\{{|{_NAME}\s*\+))""")
_PARAMS = re.compile(r"""(?<![\w$])([\w$]*)\s*\(((?:[\w$,\s=.:{}]|"[^"\n]*"|'[^'\n]*')*)\)\s*(?:=>|\{)"""
                     rf"|(?<![\w$.])({_NAME})\s*=>")
_NOT_FUNCTIONS = frozenset({"if", "while", "for", "switch", "with"})  # "if (API) {" declares no parameter
_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`|[()\[\]{},;]', re.DOTALL)
_TERM = re.compile(rf"""\s*(?:"([^"\\]*)"|'([^'\\]*)'|`([^`\\]*)`|({_NAME}(?:\.{_NAME})*)(?:\([^()]*\))?)"""
                   r"\s*(\+|$)")
_ARROW = re.compile(rf"^(?:\([\w$,\s]*\)|{_NAME})\s*=>\s*")
_QUERY_NAME = re.compile(r"(?:^|\.)(?:qs|query\w*|search\w*|params\w*)$", re.IGNORECASE)
_SAFE_PATH = re.compile(r"(?:/(?:[\w.~:@!$&'*;=%-]|\$\{[\w$]*\})*)+")
_ASSET = re.compile(r"\.(?:js|mjs|css|map|html?|svg|png|jpe?g|gif|ico|webp|woff2?|ttf)$", re.IGNORECASE)
_UNKNOWN, _FROM_CONST = "${x}", "\0"


def bundle_hash(js: str) -> str:
    return hashlib.sha256(js.encode()).hexdigest()[:16]


def _parts(js: str, at: int) -> list[str] | None:
    """The comma-separated parts inside the bracket at ``at``, or None when it does not close in time."""
    depth, start, out = 0, at + 1, []
    for m in _TOKEN.finditer(js, at, min(len(js), at + MAX_CALL)):
        t = m.group()
        if t in ("(", "[", "{"):
            depth += 1
        elif t in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return [p for p in (*out, js[start:m.start()].strip()) if p]
        elif t == "," and depth == 1:
            out.append(js[start:m.start()].strip())
            start = m.end()
    return None


def _until_end(js: str, at: int) -> str:
    """The expression that starts at ``at``, up to the comma, semicolon or bracket that ends it."""
    depth, end = 0, min(len(js), at + MAX_CALL)
    for m in _TOKEN.finditer(js, at, end):
        t = m.group()
        if t in ("(", "[", "{"):
            depth += 1
        elif t in (")", "]", "}", ",", ";"):
            if depth == 0:
                return js[at:m.start()].strip()
            depth -= t in (")", "]", "}")
        elif depth == 0 and (nl := js.find("\n", m.end(), end)) >= 0 and not js[m.end():nl].strip():
            return js[at:m.end()].strip()  # the line ends after a string: no semicolon was written
    return js[at:end].split("\n")[0].strip()


def _fields(obj: str | None) -> dict[str, str] | None:
    """Key -> value text of an object literal (a shorthand ``{a}`` maps to itself), or None when it is not a
    literal or spreads another object into itself, so that its keys are not all known."""
    if not obj or not obj.startswith("{") or (parts := _parts(obj, 0)) is None:
        return None
    out = {}
    for p in parts:
        if p.startswith("..."):
            return None
        if m := re.match(r"""["']?([\w$-]+)["']?\s*(?::\s*(.*))?$""", p, re.DOTALL):
            out[m[1]] = (m[2] or m[1]).strip()
    return out


class _Bundle:
    """The path constants of one bundle, and how to read a path expression with them."""

    def __init__(self, js: str):
        self.js, self.consts = js, {}
        values: dict[str, set[str]] = {}
        # A name that is also a function's parameter means something else inside that function.
        params = {n for m in _PARAMS.finditer(js) if m[1] not in _NOT_FUNCTIONS
                  for n in re.findall(_NAME, m[2] or m[3] or "")}
        for m in _CONST.finditer(js):
            if (v := self.text(_until_end(js, m.end()))) is not None:
                self._add(values, m[1], v)
        for m in _ROUTES.finditer(js):
            for key, value in (_fields(js[m.start(2):m.start(2) + MAX_CALL]) or {}).items():
                if (v := self.text(_ARROW.sub("", value))) is not None:
                    self._add(values, f"{m[1]}.{key}", v)
        self.consts = {k: v for k, v in self.consts.items()
                       if len(values[k]) == 1 and k.split(".")[0] not in params}

    def _add(self, values: dict[str, set[str]], name: str, value: str) -> None:
        value = value.replace(_FROM_CONST, "")
        if value.startswith("/"):
            values.setdefault(name, set()).add(value)
            self.consts[name] = value

    def _name(self, name: str, before: str) -> str:
        if (value := self.consts.get(name)) is not None:
            return value + _FROM_CONST
        if before and not before.endswith("/") and _QUERY_NAME.search(name):
            return "?"  # "/bookings" + query: the path is complete
        return _UNKNOWN

    def text(self, expr: str) -> str | None:
        """The string an expression gives: ``${..}`` where a value is unknown, None if it cannot be read."""
        out, at, expr = "", 0, expr.strip()
        while at < len(expr):
            if (m := _TERM.match(expr, at)) is None:
                return None
            if m[3] is not None:
                if (filled := self._template(m[3], out)) is None:
                    return None
                out += filled
            else:
                out += self._name(m[4], out) if m[4] else m[1] or m[2] or ""
            at = m.end()
        return out

    def _template(self, template: str, before: str) -> str | None:
        out, at = before, 0
        for m in re.finditer(r"\$\{([^{}`]*)\}", template):
            out += template[at:m.start()]
            name = re.sub(r"\([^()]*\)$", "", m[1].strip())
            value = self._name(name, out) if re.fullmatch(rf"{_NAME}(?:\.{_NAME})*", name) else _UNKNOWN
            out += value
            at = m.end()
        out += template[at:]
        return None if "${" in re.sub(r"\$\{x\}", "", out) else out[len(before):]

    def path(self, expr: str, base: str = "") -> tuple[str, list[str]] | None:
        """(path, query parameter names) of a URL expression, or None unless it is certainly a path."""
        text = self.text(expr)
        if text is None:
            return None
        if base and not re.match(r"[\w+.-]*:?//", text):
            text = base.rstrip("/") + "/" + text.lstrip("/")
        path, _, query = text.split("#")[0].partition("?")
        # A value put right after a word: `${API}${p}` or "/api" + p. What it adds is not known.
        if re.search(r"\0\$\{x\}|\w\$\{x\}$", path):
            return None
        path = path.replace(_FROM_CONST, "")
        if path.startswith("//") or not _SAFE_PATH.fullmatch(path) or _ASSET.search(path):
            return None
        return path, re.findall(r"(?:^|&)(\w+)=\$\{", query)


def _body_names(b: _Bundle, expr: str | None) -> list[str]:
    if expr and (m := re.match(r"JSON\.stringify(\()", expr)):
        expr = next(iter(_parts(expr, m.start(1)) or []), None)
    return [f for f in _fields(expr) or {} if re.fullmatch(r"\w+", f)]


def _literal(value: str | None) -> str:
    m = re.fullmatch(r"""["'`](\w+)["'`]""", value or "")
    return m[1].upper() if m else ""


Call = tuple[str, tuple[str, list[str]], list[str]]  # method, (path, query names), body field names


def _helper_calls(b: _Bundle) -> list[Call]:
    prefix = (m.group(1) if (m := _PREFIX.search(b.js)) else "").rstrip("/")
    out = []  # ``xhr.open("GET", path)`` has the same shape, but the browser adds no prefix to its path
    for m in _HELPER.finditer(b.js):
        args = _parts(b.js, m.start(2)) or []
        if len(args) < 2 or (got := b.path(args[1])) is None:
            continue  # a full URL, a relative path or a variable: the prefix would make a false endpoint
        path, query = got
        inside = not prefix or m[1] == "open" or path == prefix or path.startswith(prefix + "/")
        out.append((_literal(args[0]), (path if inside else prefix + path, query),
                    _body_names(b, args[2] if len(args) > 2 else None)))
    return out


def _fetch_calls(b: _Bundle) -> list[Call]:
    out = []
    for m in _FETCH.finditer(b.js):
        args = _parts(b.js, m.start(1)) or []
        if not args or (got := b.path(args[0])) is None:
            continue
        options = _fields(args[1]) if len(args) > 1 else {}
        if options is None:
            continue  # options from a variable, or with another object spread in: the method is not known
        out.append((_literal(options["method"]) if "method" in options else "GET", got,
                    _body_names(b, options.get("body"))))
    return out


def _axios_calls(b: _Bundle) -> list[Call]:
    """``axios`` and every instance made with ``axios.create``, each with its own base path. An instance
    whose base is set but is not a path (another host, a build variable) is left out."""
    bases: dict[str, str | None] = {"axios": ""}
    if m := _AXIOS_DEFAULT.search(b.js):
        bases["axios"] = got[0] if (got := b.path(m[1])) else None
    for m in _AXIOS_CREATE.finditer(b.js):
        args = _parts(b.js, m.start(2))
        options = _fields(args[0]) if args else ({} if args == [] else None)
        base = None if options is None else ""
        if options and "baseURL" in options:
            base = got[0] if (got := b.path(options["baseURL"])) else None
        bases[m[1]] = None if m[1] in bases and bases[m[1]] != base else base
    out = []
    names = "|".join(re.escape(n) for n, base in bases.items() if base is not None)
    if not names:
        return out
    for m in re.finditer(rf"(?<![\w$.])({names})(?:\.(get|post|put|patch|delete|request))?(\()", b.js):
        args, base, verb = _parts(b.js, m.start(3)) or [], bases[m[1]] or "", m[2]
        if verb in (None, "request"):
            options = _fields(args[0]) if args else None
            if not options or "url" not in options:
                continue
            url, body = options["url"], options.get("data")
            method = _literal(options["method"]) if "method" in options else "GET"
        else:
            if not args:
                continue
            has_body = verb in ("post", "put", "patch")
            url, method, body = args[0], verb.upper(), args[1] if has_body and len(args) > 1 else None
            rest = args[2 if has_body else 1:]
            options = _fields(rest[0]) if rest else {}
        if (got := b.path(url, base)) is not None:
            query = [q for q in _fields((options or {}).get("params")) or {} if re.fullmatch(r"\w+", q)]
            out.append((method, (got[0], got[1] + query), _body_names(b, body)))
    return out


def add_js_to_map(amap: ApiMap, js: str) -> int:
    """Add endpoints found in ``js``. Returns how many calls were recognised."""
    b, found = _Bundle(js), 0
    for method, (path, query), body in (*_helper_calls(b), *_fetch_calls(b), *_axios_calls(b)):
        if method not in METHODS:
            continue
        ep = amap.endpoint(method, normalize_js_template(path))
        ep.sources.add("js")
        for q in query:
            ep.query_params.setdefault(q, set())
        for f in body:
            ep.body_fields.setdefault(f, None)
        found += 1
    return found
