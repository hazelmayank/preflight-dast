"""What a deployment changed: routes added or removed, and route handlers whose code changed.

Two sources, both optional:

* the router table (``router_dump``) of this deploy against the last one;
* the source of the deployed web application. Its routes are read with ``ast``: decorators such as
  ``@app.get("/path")``, ``@router.post(...)``, Flask-style ``@app.route(..., methods=[...])``, and
  ``APIRouter(prefix=...)`` / ``include_router(..., prefix=...)``. Each handler gets a fingerprint of
  its syntax tree, so a code change shows up while comments, blank lines and formatting do not.

Source is parsed, never imported or run. Files are size-capped; one that does not parse is reported and
skipped.
"""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from preflight.safety.files import read_file

from .router_dump import normalize_route

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 200
_VERBS = {"get", "post", "put", "patch", "delete"}
_ROUTER_FACTORIES = {"APIRouter", "Blueprint"}


@dataclass
class SourceRoutes:
    handlers: dict[str, str] = field(default_factory=dict)  # "METHOD /path" -> fingerprint
    problems: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RouteChanges:
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()


def diff_keys(previous: set[str], current: set[str]) -> RouteChanges:
    return RouteChanges(tuple(sorted(current - previous)), tuple(sorted(previous - current)))


def diff_handlers(previous: dict[str, str], current: dict[str, str]) -> RouteChanges:
    both = previous.keys() & current.keys()
    return RouteChanges(tuple(sorted(current.keys() - previous.keys())),
                        tuple(sorted(previous.keys() - current.keys())),
                        tuple(sorted(k for k in both if previous[k] != current[k])))


def _const_str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _prefixes(tree: ast.Module) -> dict[str, str]:
    """Router variable -> path prefix, from ``x = APIRouter(prefix=...)`` and ``include_router``."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            name = (func.id if isinstance(func, ast.Name)
                    else func.attr if isinstance(func, ast.Attribute) else "")
            prefix = _const_str(_keyword(node.value, "prefix") or _keyword(node.value, "url_prefix"))
            if name in _ROUTER_FACTORIES and prefix:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        out[target.id] = prefix
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("include_router", "register_blueprint") and node.args
                and isinstance(node.args[0], ast.Name)):
            prefix = _const_str(_keyword(node, "prefix") or _keyword(node, "url_prefix"))
            if prefix:
                out[node.args[0].id] = prefix + out.get(node.args[0].id, "")
    return out


def _fingerprint(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    body = ast.dump(fn.args) + "".join(ast.dump(s) for s in fn.body)
    body += ast.dump(fn.returns) if fn.returns else ""
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def _routes_of(fn: ast.FunctionDef | ast.AsyncFunctionDef, prefixes: dict[str, str]) -> list[str]:
    keys = []
    for dec in fn.decorator_list:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                and isinstance(dec.func.value, ast.Name)):
            continue
        attr, owner = dec.func.attr, dec.func.value.id
        path = _const_str(dec.args[0] if dec.args else _keyword(dec, "path"))
        if path is None or not (path == "" or path.startswith("/")):
            continue
        if attr in _VERBS:
            methods = [attr.upper()]
        elif attr in ("route", "api_route"):
            given = _keyword(dec, "methods")
            methods = ([m.upper() for m in (_const_str(e) for e in given.elts) if m]
                       if isinstance(given, ast.List | ast.Tuple) else ["GET"])
        else:
            continue
        full = (prefixes.get(owner, "") + path) or "/"
        keys += [f"{m} {normalize_route(full)}" for m in methods if m.lower() in _VERBS]
    return keys


def routes_from_source(text: str, name: str = "<source>") -> SourceRoutes:
    out = SourceRoutes()
    try:
        tree = ast.parse(text, filename=name)
    except (SyntaxError, ValueError, RecursionError) as exc:
        out.problems.append(f"{name} not parsed: {type(exc).__name__}")
        return out
    prefixes = _prefixes(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for key in _routes_of(node, prefixes):
                out.handlers[key] = _fingerprint(node)
    return out


def routes_from_path(path: Path | str) -> SourceRoutes:
    """One ``.py`` file, or every ``.py`` file under a directory (sorted, capped)."""
    p = Path(path)
    out = SourceRoutes()
    files = sorted(p.rglob("*.py")) if p.is_dir() else [p]
    if len(files) > MAX_FILES:
        out.problems.append(f"more than {MAX_FILES} source files; only the first {MAX_FILES} read")
        files = files[:MAX_FILES]
    for f in files:
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                out.problems.append(f"{f.name} is larger than {MAX_FILE_BYTES} bytes; skipped")
                continue
            part = routes_from_source(read_file(f), f.name)
        except OSError as exc:
            out.problems.append(f"{f.name} unreadable: {type(exc).__name__}")
            continue
        out.handlers.update(part.handlers)
        out.problems += part.problems
    return out
