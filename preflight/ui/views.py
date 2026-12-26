"""Read-only summaries for people: the live agent map, the takeover path, the executive answers and coverage.

Every number is counted from the run's own files (state, tickets, events, exports). Nothing here decides
anything, and nothing is filled in: what the run has not shown yet reads "unknown" or "not run yet".
"""

from __future__ import annotations

import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from preflight.execution.registry import CHECKS, check_for

COVERAGE = Path(__file__).with_name("coverage.yaml")
CLOSED = {"Resolved", "Rejected", "Accepted Risk"}
_PER_ATTEMPT = re.compile(r"INR ([\d,]+) per attempt")
_STEP = re.compile(r"chain step (\d): (.+)")
_BLOCKED = re.compile(r"step (\d) blocked: (HTTP \d+)")
PROPOSER = {"live": "live AI", "replay": "replayed AI recording", "rules": "team rules, no AI"}
# Which boxes of the map are at work in each state of the orchestrator.
_AT_WORK = {
    "DETECTING": {"orchestrator", "webhook", "logs", "bundle", "hosts"},
    "MAPPING": {"orchestrator", "recon", "graph", "inventory"},
    "PROPOSING": {"orchestrator", "planner"}, "PLANNING": {"orchestrator", "planner"},
    "AWAITING_CONFIRM": {"human"}, "CHECKING": {"executors", "safety", "verifier"},
    "REPORTING": {"verifier", "triage", "reporter"}, "RETESTING": {"retest", "safety", "verifier"},
    "MONITORING": {"webhook", "logs", "bundle", "hosts"}, "PAUSED_SAFETY": {"safety", "human"},
}


def _open(t: dict[str, Any]) -> bool:
    return t.get("status") not in CLOSED


def _works(t: dict[str, Any]) -> bool:
    """The flaw is still there. A person accepting the risk closes the ticket, not the hole."""
    return _open(t) or t.get("status") == "Accepted Risk"


def _latest(check: dict[str, Any]) -> str:
    return str((check.get("latest") or check).get("status", ""))


# -- the live agent map ------------------------------------------------------------------------------
def agent_map(run: dict[str, Any], tickets: list[dict[str, Any]], events: list[dict[str, Any]],
              graph: dict[str, Any], hosts: list[dict[str, Any]], exports: int, waiting: int
              ) -> dict[str, Any]:
    """The reference architecture, with what each part has done so far in this run."""
    state = str(run.get("state") or "IDLE")
    safety, sb = run.get("safety") or {}, run.get("scoreboard") or {}
    checks = run.get("checks") or {}
    verdicts = Counter(_latest(c) for c in checks.values())
    proven = {t.get("invariant_id") for t in tickets}
    endpoints = [n for k, n in (graph.get("nodes") or {}).items() if k.startswith("endpoint:")]
    seen_by = Counter(s for n in endpoints for s in n.get("sources") or [])
    labels = Counter(i.get("label") for i in run.get("inventory") or [])
    source = Counter(e.get("source") for e in events)
    llm = run.get("llm") or {}
    status = Counter(t.get("status") for t in tickets)
    severity = Counter(t.get("severity") for t in tickets)
    outside = [h for h in hosts if str(h.get("status", "")).startswith("found, not tested")]

    def box(id_: str, title: str, value: Any, detail: str) -> dict[str, Any]:
        return {"id": id_, "title": title, "value": value, "detail": detail}

    groups = [
        ("Triggers", [
            box("webhook", "CI/CD webhook", source["webhook"], "signed deploy events received"),
            box("logs", "Traffic logs", seen_by["logs"], "endpoints seen in the logs"),
            box("bundle", "Front-end bundle", seen_by["js"], "endpoints the front end calls"),
            box("hosts", "DNS and certificates", len(hosts),
                f"hosts known; {len(outside)} outside the scope, not tested"),
        ]),
        ("Learn", [
            box("orchestrator", "Orchestrator", len(run.get("milestones") or {}), "deploys handled"),
            box("recon", "Recon", len(run.get("inventory") or []), "endpoints mapped, no spec used"),
            box("graph", "Knowledge graph", len(graph.get("nodes") or {}),
                "facts: roles, tenants, workflows"),
            box("inventory", "Inventory", labels["zombie"] + labels["shadow"],
                f"hidden APIs: {labels['zombie']} zombie, {labels['shadow']} shadow"),
        ]),
        ("Plan", [
            box("planner", "Attack planner", sum(1 for i in run.get("invariants") or [] if i.get("active")),
                f"checks proposed by {PROPOSER.get(str(llm.get('mode')), 'nobody yet')}"),
        ]),
        ("Execute safely", [
            box("executors", "Executors", len(checks), "checks run, one controlled change each"),
            box("safety", "Safety layer", safety.get("requests_sent", 0),
                f"requests sent; {safety.get('out_of_scope_sent', 0)} out of scope, "
                f"{safety.get('refused', 0)} refused"),
        ]),
        ("Prove", [
            box("verifier", "Verifier", len(proven),
                f"proven twice; {verdicts['rejected']} clean now, {verdicts['inconclusive']} inconclusive"),
            box("triage", "Triage", severity["critical"] + severity["high"], "high or critical"),
        ]),
        ("Decide and report", [
            box("human", "Human reviewer", safety.get("approval_clicks", 0),
                f"approvals given; {waiting} waiting now"),
            box("reporter", "Reporter", len(tickets), f"tickets; {exports} export files, none sent"),
            box("retest", "Retest", sb.get("resolved", 0),
                f"fixes proven; {status['Reopened']} reopened"),
        ]),
    ]
    at_work = _AT_WORK.get(state, set()) | ({"human"} if waiting else set())
    return {"state": state, "version": run.get("version"), "at_work": sorted(at_work),
            "stopped": state == "PAUSED_SAFETY",
            "groups": [{"title": title, "boxes": boxes} for title, boxes in groups]}


# -- the takeover path ---------------------------------------------------------------------------------
_CHAIN = ("A copied session of the victim works", "The e-mail is changed to the attacker's address",
          "A password reset is sent to the new address", "The attacker sets a new password",
          "The attacker signs in and owns the account")


def attack_path(run: dict[str, Any], tickets: list[dict[str, Any]]) -> dict[str, Any]:
    """The account-takeover chain (INV-30): each step with its own request as proof, and where a later
    version stops it."""
    out: dict[str, Any] = {"status": "not run yet", "steps": [], "history": [], "ticket": None,
                           "note": "The copied session is simulated with our own disposable test user. How a "
                                   "session gets stolen is not tested."}
    checks = (run.get("checks") or {}).values()
    check = next((c for c in checks if c.get("check") == "account_takeover"), None)
    ticket = next((t for t in tickets if t.get("kind") == "account_takeover"), None)
    if ticket is None:
        if check:
            verdict = {"rejected": "blocked", "confirmed": "possible"}
            out["status"] = verdict.get(_latest(check), "inconclusive")
        return out
    done: dict[int, dict[str, Any]] = {}
    ev = ticket.get("evidence") or {}
    for ex in ev.get("control") or []:
        done[1] = _exchange(ex)
    for ex in ev.get("proof") or []:
        if m := _STEP.search(str(ex.get("label", ""))):
            done.setdefault(int(m[1]), _exchange(ex))
    out["steps"] = [{"step": n, "what": what, **done.get(n, {})} for n, what in enumerate(_CHAIN, 1)]
    out["ticket"], out["trials"] = ticket["id"], ticket.get("reproduced")
    out["status"] = ("possible" if _works(ticket) else "blocked" if ticket["status"] == "Resolved"
                     else "rejected by a person")
    out["accepted"] = ticket["status"] == "Accepted Risk"
    if check and _latest(check) == "rejected":
        out["last_tried"] = (check.get("latest") or check).get("version")
    for h in ticket.get("history") or []:
        if h.get("event") in ("new", "reopened"):
            out["history"].append({"version": h.get("version"), "result": "taken over"})
        elif h.get("event") == "resolved":
            m = _BLOCKED.search(str(h.get("detail", "")))
            out["history"].append({"version": h.get("version"), "result": (
                f"blocked at step {m[1]} ({m[2]})" if m else "blocked"), "step": int(m[1]) if m else None})
    return out


def _exchange(ex: dict[str, Any]) -> dict[str, Any]:
    return {k: ex.get(k) for k in ("method", "path", "status")}


# -- the executive answers ------------------------------------------------------------------------------
def executive(run: dict[str, Any], tickets: list[dict[str, Any]], path: dict[str, Any]
              ) -> list[dict[str, str]]:
    """Three questions a manager asks, answered from evidence. ``tone`` is bad, ok or unknown."""
    version = run.get("version") or ""
    left = [t for t in tickets if _open(t)]
    works = [t for t in tickets if _works(t)]
    return [_takeover(version, path), _money(works, bool(run.get("checks"))),
            _ship(run, version, left, len(works) - len(left))]


def _answer(question: str, tone: str, answer: str, why: str) -> dict[str, str]:
    return {"question": question, "tone": tone, "answer": answer, "why": why}


def _takeover(version: str, path: dict[str, Any]) -> dict[str, str]:
    q, last = "Can someone take over an account?", (path["history"] or [{}])[-1]
    if path["status"] == "possible":
        return _answer(q, "bad", "Yes", "a copied session is enough to change the e-mail, reset the password "
                                        "and sign in; every step is proven"
                       + ("; a person accepted this risk" if path.get("accepted") else ""))
    if path["status"] == "blocked":
        why = (f"it worked on {path['history'][0]['version']}; {last['version']}: {last['result']}"
               if path["history"] else f"the chain was tried on {version} and stopped")
        if (tried := path.get("last_tried")) and path["history"] and tried != last["version"]:
            why += f"; still blocked on {tried}"
        return _answer(q, "ok", "Not through the tested chain", why)
    return _answer(q, "unknown", "Unknown", f"the takeover chain is {path['status']}")


def _money(works: list[dict[str, Any]], ran: bool) -> dict[str, str]:
    q = "Is money at risk?"
    at_risk = sorted(((int(m[1].replace(",", "")), t) for t in works
                      if (m := _PER_ATTEMPT.search(str(t.get("impact", ""))))), key=lambda x: -x[0])
    if at_risk:
        amount, t = at_risk[0]
        n = len(at_risk)
        return _answer(q, "bad", f"Yes, INR {amount:,} per attempt",
                       f"largest of {n} unfixed money {'flaw' if n == 1 else 'flaws'}: {t.get('method')} "
                       f"{t.get('endpoint')} (synthetic booking amounts)")
    if not ran:
        return _answer(q, "unknown", "Unknown", "no check has run yet")
    return _answer(q, "ok", "No open money flaw", "every proven money flaw is closed, or none was found")


def _ship(run: dict[str, Any], version: str, left: list[dict[str, Any]], accepted: int) -> dict[str, str]:
    q = f"Can {version or 'this release'} ship?"
    serious = [t for t in left if t.get("severity") in ("critical", "high")]
    if serious:
        return _answer(q, "bad", "No", f"{len(serious)} high or critical "
                                       f"{'finding is' if len(serious) == 1 else 'findings are'} open")
    if "checks_done" not in ((run.get("milestones") or {}).get(version) or {}):
        return _answer(q, "unknown", "Not known yet", "the checks of this release have not finished")
    checks = run.get("checks") or {}
    unsure = sum(1 for c in checks.values() if _latest(c) not in ("confirmed", "rejected"))
    return _answer(q, "ok", "No known blocker", f"{len(checks) - unsure} checks reached a verdict, {unsure} "
                                                f"did not; {len(left)} lower findings open"
                   + (f"; {accepted} accepted by a person" if accepted else ""))


# -- coverage per vulnerability class -------------------------------------------------------------------
@lru_cache(maxsize=1)
def _classes() -> dict[str, dict[str, Any]]:
    return yaml.safe_load(COVERAGE.read_text(encoding="utf-8"))


def coverage(run: dict[str, Any], tickets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per class of the problem statement: what is tested, what this run showed, what is not."""
    ran, clean, unsure = Counter(), Counter(), Counter()
    for c in (run.get("checks") or {}).values():
        cls = check_for(c["check"]).vuln_class
        ran[cls] += 1
        clean[cls] += _latest(c) == "rejected"
        unsure[cls] += _latest(c) not in ("confirmed", "rejected")
    found = Counter(check_for(t["kind"]).vuln_class for t in tickets if t.get("kind"))
    still = Counter(check_for(t["kind"]).vuln_class for t in tickets if t.get("kind") and _open(t))
    return [{"class": cls, "title": c["title"], "not_covered": c["not_covered"],
             "checks": sorted(s.kind.replace("_", " ") for s in CHECKS.values() if s.vuln_class == cls),
             "ran": ran[cls], "found": found[cls], "open": still[cls], "clean": clean[cls],
             "inconclusive": unsure[cls]} for cls, c in _classes().items()]
