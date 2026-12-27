"""Run Preflight on VAmPI, a public vulnerable API we did not write: first its vulnerable mode, then its
secure mode as the "fix".

    git clone https://github.com/erev0s/VAmPI ~/vampi/VAmPI
    python -m venv ~/vampi/venv && ~/vampi/venv/bin/pip install -r ~/vampi/VAmPI/requirements.txt
    python -m bench.vampi.run --vampi ~/vampi/VAmPI --python ~/vampi/venv/bin/python

This file plays everyone around the agent: it starts VAmPI on loopback, makes accounts, records what two
ordinary users do (register, sign in, read and add books, edit their own profile), stands in for the human as
``bench-operator``, and switches VAmPI to its secure mode after the first cycle. The agent gets the recording
and ``bench/vampi/config.yaml``. It never sees VAmPI's list of flaws; ``listed_issues.yaml`` is compared with
the tickets after the run. VAmPI's flaws are public, so this is a run on a third-party app, not a blind test.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from demo import run_demo  # noqa: E402  (its scripted stand-in for the human)
from preflight.discovery.invariant_schema import base_id  # noqa: E402
from preflight.llm.base import PROVIDER_ENV  # noqa: E402
from preflight.orchestrator.factory import LIVE, SCOPE, build  # noqa: E402

HERE, BASE = Path(__file__).resolve().parent, "http://127.0.0.1:8000"
DATA, OUT = HERE / "data", ROOT / "out" / "vampi"
BOOKS = {"ann": ("garden-notes", "winter-recipes"), "bob": ("engine-manual", "chess-openings")}
START = "from config import vuln_app; import app; vuln_app.run(host='127.0.0.1', port=8000, debug=False)"


def start(folder: Path, python: Path, vulnerable: bool) -> subprocess.Popen:
    proc = subprocess.Popen([str(python), "-c", START], cwd=folder, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            env={**os.environ, "vulnerable": str(int(vulnerable)), "tokentimetolive": "3600"})
    run_demo.wait_up(BASE + "/")
    return proc


class Browser:
    """One user's session. Every call is recorded the way a browser's HAR export would hold it."""

    entries: list[dict] = []

    def __init__(self) -> None:
        self.token = ""

    def call(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        r = httpx.request(method, BASE + path, json=body, headers=headers, timeout=10)
        self.entries.append({
            "request": {"method": method, "url": BASE + path, "queryString": [],
                        "headers": [{"name": k, "value": "(left out)"} for k in headers],
                        **({"postData": {"text": json.dumps(body)}} if body else {})},
            "response": {"status": r.status_code, "content": {"text": r.text}}})
        return r


def prepare() -> None:
    """Fill VAmPI's database, make the accounts and record the normal journeys."""
    shutil.rmtree(DATA, ignore_errors=True)
    DATA.mkdir(parents=True)
    httpx.get(BASE + "/createdb", timeout=20).raise_for_status()
    people = {n: "Pf-" + secrets.token_urlsafe(12) for n in
              ("ann", "bob", "attacker", "victim-1", "victim-2", "victim-3", "victim-4")}
    for name, password in people.items():
        httpx.post(BASE + "/users/v1/register", timeout=10, json={
            "username": name, "password": password, "email": f"{name}@example.test"}).raise_for_status()
    Browser.entries = []
    for name, books in BOOKS.items():
        web = Browser()
        web.call("GET", "/")
        login = web.call("POST", "/users/v1/login", {"username": name, "password": people[name]})
        web.token = login.json()["auth_token"]
        web.call("GET", "/me")
        for title in books:
            web.call("POST", "/books/v1", {"book_title": title, "secret": f"note of {name}"})
        web.call("GET", "/books/v1")
        for title in books:
            web.call("GET", f"/books/v1/{title}")
        web.call("GET", "/users/v1")
        web.call("GET", f"/users/v1/{name}")
        web.call("PUT", f"/users/v1/{name}/email", {"email": f"{name}@example.test"})
        web.call("PUT", f"/users/v1/{name}/password", {"password": people[name]})
    (DATA / "journeys.har").write_text(json.dumps({"log": {"entries": Browser.entries}}, indent=1), "utf-8")
    now = datetime.now(UTC)
    rows = [{"ts": (now - timedelta(days=day)).isoformat(timespec="seconds"), "method": e["request"]["method"],
             "path": e["request"]["url"].removeprefix(BASE), "status": e["response"]["status"],
             "source": "web"} for day in range(20, 0, -1) for e in Browser.entries]
    (DATA / "access.jsonl").write_text("\n".join(map(json.dumps, rows)) + "\n", "utf-8")
    personas = {n: {"email": n, "password": p, "mailbox_key": secrets.token_urlsafe(12),
                    **({"spare_email": f"{n}-spare"} if n != "attacker" else {})}
                for n, p in people.items() if n not in BOOKS}
    (DATA / "accounts.yaml").write_text(yaml.safe_dump({
        "accounts": {n: {"email": n, "password": people[n]} for n in BOOKS}, "personas": personas}), "utf-8")


def compare(tickets: list[dict]) -> list[dict]:
    """VAmPI's own list against the tickets, once the run is over."""
    out = []
    for issue in yaml.safe_load((HERE / "listed_issues.yaml").read_text(encoding="utf-8")):
        hit = next((t for t in tickets if base_id(t["invariant_id"]) == issue["check"]
                    and issue["path"] in t["endpoint"]), None)
        out.append({**issue, "ticket": hit and hit["id"], "after_secure_mode": hit and hit["status"]})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--vampi", type=Path, required=True, help="a checkout of github.com/erev0s/VAmPI")
    ap.add_argument("--python", type=Path, required=True, help="a Python with VAmPI's requirements installed")
    ap.add_argument("--llm", choices=("none", *LIVE), default="none")
    args = ap.parse_args()
    os.environ[PROVIDER_ENV] = args.llm
    os.chdir(ROOT)
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    vampi = [start(args.vampi.expanduser(), args.python.expanduser(), vulnerable=True)]
    try:
        prepare()
        run_demo.OPERATOR = "bench-operator"
        orch = build(HERE / "config.yaml", ROOT / "demo" / "live.scope.yaml" if args.llm in LIVE else SCOPE)
        stop, counts = threading.Event(), {"approved": 0, "plans": 0, "reviewed": 0}
        first: dict = {}

        def switch() -> None:
            run_demo.wait_cycles(orch, 1)
            first.update({k: f"{v.get('status')}: {v.get('reason') or v.get('note') or ''}"[:200]
                          for k, v in orch.checks.items()})
            vampi[0].terminate()
            vampi[0].wait(timeout=10)
            vampi[0] = start(args.vampi.expanduser(), args.python.expanduser(), vulnerable=False)
            run_demo.say("developer", "VAmPI restarted in its secure mode")
            run_demo.wait_cycles(orch, 2)
            orch.stop("bench: both modes were tested")

        threading.Thread(target=run_demo.operator, args=(OUT, stop, counts), daemon=True).start()
        threading.Thread(target=switch, daemon=True).start()
        t0 = time.time()
        result = orch.run()
        stop.set()
        tickets, llm = orch.tickets.all(), orch.rs.data.get("llm") or {}
        report = {
            "app": "VAmPI", "result": result, "seconds": round(time.time() - t0),
            "date": time.strftime("%Y-%m-%d"),
            "agent_commit": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                                           check=False).stdout.strip(),
            "vampi_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=args.vampi.expanduser(),
                                           capture_output=True, text=True, check=False).stdout.strip(),
            "proposals_from": {k: llm.get(k) for k in ("mode", "source", "model", "compared", "error")},
            "endpoints": sorted(orch.recon.amap.keys()) if orch.recon else [],
            "checks_vulnerable_mode": first,
            "tickets": [{k: t.get(k) for k in ("id", "invariant_id", "endpoint", "severity", "status",
                                               "opened_on_version")} for t in tickets],
            "listed_issues": compare(tickets), "safety": orch.safety_summary(), "human": counts}
        (OUT / "result.json").write_text(json.dumps(report, indent=1, default=str) + "\n", "utf-8")
        print(json.dumps(report, indent=1, default=str))
    finally:
        vampi[0].terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
