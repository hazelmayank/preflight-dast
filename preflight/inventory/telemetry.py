"""Are the access logs complete enough to say that nobody called a route?

Logs are evidence of activity only for the time and the traffic they cover. A route with no rows counts
as inactive only when the export is declared (a manifest says from when to when, and at what sampling
rate), the days of the observation window all have rows, and almost no row is unreadable. Short of that
the answer is "unknown", never "unused": a quiet route in a broken log is not a zombie.

The log file and the manifest are untrusted input. Rows that cannot be read, or that fall outside the
declared export, are counted and never used.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from preflight.recon.api_map import templatize
from preflight.safety.files import read_file

from .policy import TelemetryRules

MAX_MANIFEST_BYTES = 100_000
MAX_ROWS = 2_000_000
_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


@dataclass
class RouteTraffic:
    window_hits: int = 0
    total_hits: int = 0
    last_request: str = ""


@dataclass
class Telemetry:
    status: str  # complete | partial | insufficient
    declared_export: bool
    source: str
    window_days: int
    window_start: str = ""
    window_end: str = ""
    sampling_rate: float | None = None
    rows: int = 0
    malformed: int = 0
    days_with_rows: int = 0
    day_coverage: float = 0.0
    max_gap_days: int = 0
    earliest: str = ""
    latest: str = ""
    problems: list[str] = field(default_factory=list)
    routes: dict[str, RouteTraffic] = field(default_factory=dict, repr=False)

    def summary(self) -> dict[str, Any]:
        out = asdict(self)
        out.pop("routes")
        return out


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Export:
    source: str
    start: datetime
    end: datetime
    sampling_rate: float


def load_manifest(path: Path) -> Export:
    """The export manifest written next to the logs. Raises ValueError if it is not usable."""
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_MANIFEST_BYTES} bytes")
    data = json.loads(read_file(path))
    if not isinstance(data, dict):
        raise ValueError("manifest must be an object")
    start, end, rate = _ts(data.get("from")), _ts(data.get("to")), data.get("sampling_rate")
    source = data.get("source", "")
    if start is None or end is None or end <= start:
        raise ValueError("manifest needs ISO 'from' and 'to' times, with 'to' after 'from'")
    if isinstance(rate, bool) or not isinstance(rate, int | float) or not 0 < rate <= 1:
        raise ValueError("manifest 'sampling_rate' must be a number in (0, 1]")
    if not isinstance(source, str) or len(source) > 80:
        raise ValueError("manifest 'source' must be a short string")
    return Export(source, start, end, float(rate))


def _rows(path: Path) -> tuple[list[tuple[datetime, str]], int]:
    good: list[tuple[datetime, str]] = []
    bad = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh):
            if n >= MAX_ROWS:
                raise ValueError(f"more than {MAX_ROWS} rows")
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                bad += 1
                continue
            dt = _ts(row.get("ts")) if isinstance(row, dict) else None
            method = row.get("method") if isinstance(row, dict) else None
            rpath = row.get("path") if isinstance(row, dict) else None
            if (dt is None or not isinstance(method, str) or method.upper() not in _METHODS
                    or not isinstance(rpath, str) or not rpath.startswith("/") or len(rpath) > 2000):
                bad += 1
                continue
            good.append((dt, f"{method.upper()} {templatize(rpath)}"))
    return good, bad


def _longest_gap(days: list[date], covered: set[date]) -> int:
    longest = run = 0
    for d in days:
        run = 0 if d in covered else run + 1
        longest = max(longest, run)
    return longest


def assess(logs: Path | None, manifest: Path | None, rules: TelemetryRules, window_days: int) -> Telemetry:
    """Read the logs once: per-route traffic for the window, and how far the logs can be trusted."""
    t = Telemetry("insufficient", False, logs.name if logs else "", window_days)
    if logs is None:
        t.problems.append("no access logs supplied: activity cannot be judged")
        return t
    try:
        rows, t.malformed = _rows(logs)
    except (OSError, ValueError) as exc:
        t.problems.append(f"access logs unreadable: {exc}")
        return t

    export: Export | None = None
    if manifest is not None:
        try:
            export = load_manifest(manifest)
        except (OSError, ValueError) as exc:
            t.problems.append(f"export manifest not used: {exc}")
    elif rules.require_declared_export:
        t.problems.append("no export manifest: the logs do not say which time they cover")
    t.declared_export = export is not None
    if export:
        t.sampling_rate, t.source = export.sampling_rate, export.source or t.source

    if export:
        inside = [(dt, k) for dt, k in rows if export.start <= dt < export.end]
        t.malformed += len(rows) - len(inside)
        rows = inside
    t.rows = len(rows)
    total = t.rows + t.malformed
    if not rows:
        t.problems.append("no readable log rows")
        return t

    t.earliest, t.latest = _iso(min(dt for dt, _ in rows)), _iso(max(dt for dt, _ in rows))
    end = export.end if export else max(dt for dt, _ in rows) + timedelta(seconds=1)
    start = end - timedelta(days=window_days)
    t.window_start, t.window_end = _iso(start), _iso(end)
    if export and export.start > start:
        t.problems.append(f"the export starts at {_iso(export.start)}, after the window start "
                          f"{t.window_start}")

    for dt, key in rows:
        r = t.routes.setdefault(key, RouteTraffic())
        r.total_hits += 1
        r.last_request = max(r.last_request, _iso(dt))
        if start <= dt < end:
            r.window_hits += 1

    last_day = (end - timedelta(microseconds=1)).astimezone(UTC).date()
    days = [last_day - timedelta(days=i) for i in range(window_days)]
    covered = {dt.astimezone(UTC).date() for dt, _ in rows if start <= dt < end}
    t.days_with_rows = len(covered & set(days))
    t.day_coverage = round(t.days_with_rows / window_days, 3)
    t.max_gap_days = _longest_gap(days, covered)

    if t.day_coverage < rules.partial_day_coverage:
        t.problems.append(f"only {t.days_with_rows} of {window_days} days in the window have log rows")
        return t
    if t.day_coverage < rules.complete_day_coverage:
        t.problems.append(f"only {t.days_with_rows} of {window_days} days in the window have log rows")
    if t.max_gap_days > rules.max_gap_days:
        t.problems.append(f"{t.max_gap_days} days in a row without any log row")
    if export and export.sampling_rate < rules.min_sampling_rate:
        t.problems.append(f"logs are sampled at {export.sampling_rate:g}: a rare route can be missed")
    if total and t.malformed / total > rules.max_malformed_ratio:
        t.problems.append(f"{t.malformed} of {total} rows unreadable or outside the declared export")
    t.status = "partial" if t.problems else "complete"
    return t
