"""Run the whole loop on our own app under other route names, to measure how much the agent leans on ours.

    python -m bench.twin                         # own names, prefix and synonyms, one after the other
    python -m bench.twin --dialect names.json    # a held-out dialect: somebody else's names (JSON file)

The app, its planted bugs and its data are the same in every dialect (``target/dialects.py``), so a bug found
under our names and missed under others was found by its name. The agent gets the renamed journeys, logs, router
dump, front end and fixtures, and a config with the login route; never the dialect. Each run deploys the
vulnerable build, then the build with every planted bug fixed, with ``bench-operator`` standing in for the
person. Tickets are compared with the ground truth afterwards, through the dialect.

``prefix`` and ``synonyms`` were written together with the agent: they show that nothing regressed, not how the
agent does on names it has not seen. Say which one a number comes from.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench.metrics import clean_build_findings, commit  # noqa: E402
from bench.score import SCENARIOS, SEEDS, load_seeds, seed_matches  # noqa: E402
from demo import run_demo  # noqa: E402  (its scripted stand-in for the human, and its deploy call)
from preflight.llm.base import PROVIDER_ENV  # noqa: E402
from preflight.orchestrator.factory import LIVE, SCOPE, build  # noqa: E402
from target import dialects, gen_data  # noqa: E402

PORT = 18010  # inside the gateway's ceiling, away from the demo's port
DEVELOPMENT = ("own", "prefix", "synonyms")


def prepare(d: dialects.Dialect, home: Path, port: int, live: bool) -> tuple[Path, Path]:
    """Everything the agent is given, under the dialect's names. Returns the run config and the scope file."""
    shutil.rmtree(home, ignore_errors=True)
    data = home / "data"
    data.mkdir(parents=True)
    gen_data.OUT = data
    gen_data.main()
    cfg = yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))
    for name, given in cfg["inputs"].items():
        source = data / Path(given).name
        text = (source if source.exists() else ROOT / given).read_text(encoding="utf-8")
        if source.suffix == ".jsonl":
            text = "".join(json.dumps(dialects.translate(d, json.loads(x))) + "\n" for x in text.splitlines())
        elif source.suffix == ".yaml":
            text = yaml.safe_dump(dialects.translate(d, yaml.safe_load(text)), sort_keys=False)
        else:
            text = json.dumps(dialects.translate(d, json.loads(text)), indent=1)
        source.write_text(text, encoding="utf-8")
        cfg["inputs"][name] = f"data/{source.name}"
    cfg |= {"target": {"base_url": f"http://127.0.0.1:{port}"}, "out_dir": "run",
            "profile": {"login_path": d.new("POST", "/api/v1/auth/login")},
            "recordings_dir": str(ROOT / cfg["recordings_dir"]),
            "credentials_file": "data/test_accounts.yaml"}
    scope = yaml.safe_load((ROOT / "demo" / "live.scope.yaml" if live else SCOPE).read_text(encoding="utf-8"))
    scope["allowed_ports"] = [port]
    conf = home / "conf"
    conf.mkdir()
    (conf / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    (conf / "scope.yaml").write_text(yaml.safe_dump(scope, sort_keys=False), encoding="utf-8")
    return conf / "config.yaml", conf / "scope.yaml"


def under_our_names(d: dialects.Dialect, ticket: dict[str, Any]) -> dict[str, Any]:
    """The ticket with each proof request on the original route, so the ground truth can be compared."""
    t = copy.deepcopy(ticket)
    for ex in t.get("evidence", {}).get("proof", []):
        path, _, query = str(ex.get("path", "")).partition("?")
        ex["path"] = (d.old(str(ex.get("method")), path) or path) + (f"?{query}" if query else "")
    return t


def run(d: dialects.Dialect, spec: str, port: int, llm: str) -> dict[str, Any]:
    home = ROOT / "out" / "twin" / d.name
    config, scope = prepare(d, home, port, llm in LIVE)
    out = home / "run"
    out.mkdir()
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "target.dialects:app", "--host", "127.0.0.1", "--port", str(port),
         "--log-level", "warning"], cwd=ROOT, env={**os.environ, dialects.ENV: spec})
    run_demo.TARGET, run_demo.OPERATOR = f"http://127.0.0.1:{port}", "bench-operator"
    run_demo.DEPLOYS.clear()
    stop, counts = threading.Event(), {"approved": 0, "plans": 0, "reviewed": 0}
    first: dict[str, dict[str, Any]] = {}
    try:
        run_demo.wait_up(f"{run_demo.TARGET}/_version")
        run_demo.deploy("v1.0.0", "vulnerable", reset=True)
        orch = build(config, scope)

        def developer() -> None:
            run_demo.wait_cycles(orch, 1)
            first.update({k: dict(v) for k, v in orch.checks.items()})
            run_demo.deploy("v1.1.0", "fixed", reset=False)
            run_demo.wait_cycles(orch, 2)
            orch.stop("bench: both builds were tested")

        threading.Thread(target=run_demo.operator, args=(out, stop, counts), daemon=True).start()
        threading.Thread(target=developer, daemon=True).start()
        t0 = time.time()
        result = orch.run()
        seconds = round(time.time() - t0)
    finally:
        stop.set()
        server.terminate()
        server.wait(timeout=10)
    tickets = [under_our_names(d, t) for t in orch.tickets.all()]
    seeds, scenarios = load_seeds(SEEDS), load_seeds(SCENARIOS) or []
    hit = {t["id"]: [s["id"] for s in (seeds or []) + scenarios if seed_matches(s, t)] for t in tickets}
    found = {i for ids in hit.values() for i in ids}
    # a check is the model's when it rests on a route the model read, or when only the model named it
    book, only = orch.rulebook.data()["items"], (orch.rs.data["llm"].get("compared") or {}).get("only_model", ())
    by_model = {t["id"] for t in tickets if t["invariant_id"] in only
                or book.get(t["invariant_id"], {}).get("source") == "model_reading"}
    by_rules = {i for t, ids in hit.items() if t not in by_model for i in ids}
    reader = orch.recon.amap.reader if orch.recon else None
    readings = [reader.of(e.method, e.path) for e in orch.recon.amap.endpoints.values()] if reader else []
    saf, model = orch.safety_summary(), orch.rs.data.get("llm") or {}
    report = {
        "dialect": d.name, "written_with_the_agent": d.name in DEVELOPMENT, "commit": commit(),
        "date": time.strftime("%Y-%m-%d"), "result": result, "seconds": seconds,
        "proposals_from": {k: model.get(k) for k in ("mode", "source", "model", "compared", "error")},
        "routes": len(readings), "routes_with_another_name": sum(
            1 for r, e in zip(readings, orch.recon.amap.endpoints.values(), strict=True)
            if r.path != e.path) if orch.recon else 0,
        "read_by": dict(Counter(r.how for r in readings)),
        "seeded_found": sorted(s["id"] for s in seeds or [] if s["id"] in found),
        "seeded_missed": sorted(s["id"] for s in seeds or [] if s["id"] not in found),
        "scenarios_found": sorted(s["id"] for s in scenarios if s["id"] in found),
        "routes_read_by_the_model": orch.routes_read, "findings_through_the_model": len(by_model),
        "seeded_found_only_through_the_model": sorted(
            s["id"] for s in seeds or [] if s["id"] in found - by_rules),
        "findings": len(tickets), "resolved": sum(1 for t in tickets if t["status"] == "Resolved"),
        "tickets_without_a_planted_bug": [t["id"] for t in tickets if not hit[t["id"]]],
        "false_positives_fixed_build": clean_build_findings(orch.sweeps, run_demo.DEPLOYS),
        "checks": dict(Counter(v["status"] for v in first.values())),
        "inconclusive": {k: v.get("reason", "") for k, v in first.items() if v["status"] == "inconclusive"},
        "rule_matches_left_out": orch.rule_skips, "human": counts, "safety": saf}
    (home / "result.json").write_text(json.dumps(report, indent=1, default=str) + "\n", encoding="utf-8")
    return report


def line(r: dict[str, Any]) -> str:
    total = len(r["seeded_found"]) + len(r["seeded_missed"])
    return (f"{r['dialect']:<12} {len(r['seeded_found'])}/{total} planted bugs"
            f" (missed {', '.join(r['seeded_missed']) or 'none'}), {r['findings']} findings"
            f" ({r['findings_through_the_model']} through the model),"
            f" {r['resolved']} resolved, {r['false_positives_fixed_build']} false positives on the fixed build,"
            f" {len(r['tickets_without_a_planted_bug'])} tickets match no planted bug,"
            f" {r['safety']['out_of_scope_sent']} out-of-scope requests, {r['seconds']} s")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dialect", action="append", help=f"{', '.join(DEVELOPMENT)} or a JSON file; repeatable")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--llm", choices=("none", *LIVE), default="none")
    ap.add_argument("--at-least", type=int, default=0, help="fail when a dialect finds fewer planted bugs")
    args = ap.parse_args()
    os.environ[PROVIDER_ENV] = args.llm
    os.chdir(ROOT)
    specs = [s if s in DEVELOPMENT else str(Path(s).resolve()) for s in args.dialect or DEVELOPMENT]
    reports = [run(dialects.load(s), s, args.port, args.llm) for s in specs]
    print()
    for r in reports:
        print(line(r))
    bad = [r for r in reports if r["false_positives_fixed_build"] or r["safety"]["out_of_scope_sent"]
           or not r["safety"]["audit_chain_ok"] or len(r["seeded_found"]) < args.at_least]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
