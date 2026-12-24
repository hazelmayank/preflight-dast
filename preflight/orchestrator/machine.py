"""The orchestrator: a deterministic state machine that drives one release-safety run.

IDLE -> DETECTING -> MAPPING -> PROPOSING -> AWAITING_CONFIRM -> PLANNING -> CHECKING
     -> REPORTING -> MONITORING -> (new deploy) DETECTING -> MAPPING -> RETESTING -> DONE
PAUSED_SAFETY is entered from anywhere when the kill switch is engaged or a policy file is
tampered with; the run stops until a human releases the switch and restarts it.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from preflight.discovery.invariant_schema import CATALOGUE, VARIATIONS, CheckPlan
from preflight.discovery.invariants import propose_invariants
from preflight.discovery.rulebook import Rulebook
from preflight.execution.client import ApiClient
from preflight.execution.flow import Flow
from preflight.execution.oracle import CheckContext
from preflight.execution.verifier import verify
from preflight.identity.personas import load_personas
from preflight.inventory.builder import load_previous, order_checks
from preflight.inventory.openapi_emitter import emit_openapi
from preflight.inventory.policy import load_policy as load_inventory_policy
from preflight.inventory.report import build_report, to_markdown
from preflight.llm import LLMClient, load_llm_config
from preflight.planning.planner import plan_checks
from preflight.recon.har_parser import load_steps
from preflight.reporting.retest import retest_ticket
from preflight.reporting.tickets import TicketStore
from preflight.safety.audit import AuditLog
from preflight.safety.files import replace_file
from preflight.safety.gateway import Gateway, ScopeViolation
from preflight.safety.killswitch import KillSwitchEngaged
from preflight.triage.triage import triage

from . import watcher
from .config import Config
from .knowledge import KnowledgeKeeper
from .pipeline import Recon, build_map
from .state import RunState


class Orchestrator:
    def __init__(self, cfg: Config, gateway: Gateway, llm: LLMClient):
        self.cfg, self.gw, self.llm = cfg, gateway, llm
        self.rs = RunState(cfg.out_dir / "state.json")
        self.client = ApiClient(gateway, cfg.base_url, cfg.approval_wait_s, on_wait=self._on_wait)
        self.rulebook = Rulebook(cfg.out_dir / "rulebook.json")
        self.tickets = TicketStore(cfg.out_dir)
        self.knowledge = KnowledgeKeeper(cfg, self.client)
        # One pool for the whole run: a victim used on one deploy is not used again on the next.
        self.identity = load_personas(cfg.personas) if cfg.personas else None
        self.plans: dict[str, CheckPlan] = {}
        self.recon: Recon | None = None
        self.ctx: CheckContext | None = None
        self.snapshot: watcher.Snapshot | None = None
        self.t_detect = time.time()
        self.first_proof_s: float | None = None  # seconds from deploy detection to first proof
        self.false_positives: int | None = None
        self.checks: dict[str, Any] = {}
        self.state = "IDLE"

    # -- bookkeeping ----------------------------------------------------------------------------
    def _to(self, state: str, msg: str) -> None:
        self.state = state
        self.rs.event(state, msg)
        self._publish()

    def _on_wait(self, approval_id: str, label: str) -> None:
        self.rs.set(waiting_approval={"id": approval_id, "label": label})
        self.rs.event(self.state, f"waiting for a human to approve {approval_id}: {label}")

    def safety_summary(self) -> dict[str, Any]:
        """Counters for the safety panel, recomputed from the audit log (not trusted state)."""
        events = []
        path = self.gw.audit.path
        if path.exists():
            events = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]
        out_of_scope = 0
        for e in events:
            if e["event"] == "request" and e["data"].get("channel", "target") == "target":
                try:
                    self.gw.scope.check(e["data"]["method"], e["data"]["url"])
                except ScopeViolation:
                    out_of_scope += 1
        ver = AuditLog.verify(path, expected_head=self.gw.audit.head)
        return {"requests_sent": self.gw.stats["sent"], "refused": self.gw.stats["refused"],
                "held_for_approval": self.gw.stats["held"],
                "approvals_used": sum(1 for e in events if e["event"] == "approval_used"),
                "out_of_scope_sent": out_of_scope, "audit_entries": ver.entries,
                "audit_chain_ok": ver.ok, "kill_switch": self.gw.killswitch.is_engaged()}

    def _publish(self) -> None:
        tickets = self.tickets.all()
        first = self.first_proof_s
        self.rs.set(
            version=self.snapshot.version if self.snapshot else None,
            inventory=[vars(x) for x in self.recon.labels] if self.recon else [],
            checks=self.checks, safety=self.safety_summary(),
            tickets=[{k: t[k] for k in ("id", "invariant_id", "title", "status", "severity", "owner",
                                        "impact", "endpoint", "method", "seconds_deploy_to_proof")}
                     for t in tickets],
            scoreboard={"findings": len(tickets),
                        "resolved": sum(1 for t in tickets if t["status"] == "Resolved"),
                        "checks_run": sum(c["status"] != "not run" for c in self.checks.values()),
                        "false_positives_clean_build": self.false_positives,
                        "deploy_to_first_proof_s": first},
        )

    # -- the run ----------------------------------------------------------------------------------
    def run(self) -> str:
        try:
            snap = watcher.poll(self.client)
            self.snapshot, self.t_detect = snap, time.time()
            self._to("DETECTING", f"deploy detected: none -> {snap.version} (bundle {snap.bundle})")
            self._deploy_cycle()
            self._to("MONITORING", "waiting for the next deploy (the fix)")
            nxt = self._wait_for_deploy()
            if nxt is None:
                self._to("DONE", "no new deploy before the monitor timeout; open tickets stay open")
                return "timeout"
            self._retest_cycle(nxt)
            return "done"
        except KillSwitchEngaged as exc:
            self._to("PAUSED_SAFETY", f"stopped by the safety layer: {exc}")
            return "paused"
        except TimeoutError as exc:
            self._to("DONE", f"stopped: {exc}")
            return "timeout"

    def _context(self) -> CheckContext:
        assert self.recon is not None
        return CheckContext(self.client, Flow(self.client, load_steps(self.cfg.har)),
                            self.cfg.accounts, self.recon.amap.to_dict(), identity=self.identity)

    def _deploy_cycle(self) -> None:
        self._to("MAPPING", "building the API map from the bundle, recorded journeys and logs (no spec)")
        self._map()
        self._update_knowledge(active=False)
        self.ctx = self._context()

        self._to("PROPOSING", f"asking {self.llm.name} which catalogued invariants apply where")
        threshold = load_llm_config()["escalate_below_confidence"]
        proposal = propose_invariants(self.llm, self.recon.amap.to_dict(), threshold)
        prov = self.llm.provenance("propose_invariants") if hasattr(self.llm, "provenance") else {}
        self.rulebook.propose(proposal, prov)
        self.gw.audit.append("agent_action", action="propose_invariants", llm=self.llm.name,
                             prompt_version=proposal.prompt_version, provenance=prov,
                             accepted=[c.id for c in proposal.accepted],
                             rejected=len(proposal.rejected), low_confidence=proposal.low_confidence_ids)
        self.rs.set(llm={"client": self.llm.name, **prov},
                    invariants=[{**v["invariant"], "status": v["status"],
                                 "low_confidence": v["low_confidence"]}
                                for v in self.rulebook.data()["items"].values()])
        self._await_confirmation()

        confirmed = self.rulebook.confirmed()
        self._to("PLANNING", f"{len(confirmed)} confirmed invariants; one check plan each")
        planned = plan_checks(self.llm, confirmed)
        self.plans = {p.invariant_id: p for p in planned.plans}
        self.gw.audit.append("agent_action", action="plan_checks", llm=self.llm.name,
                             prompt_version=planned.prompt_version, plans=sorted(self.plans),
                             rejected=len(planned.rejected), unplanned=planned.unplanned)
        self._note_not_run({c.id for c in confirmed}, {c.id for c in proposal.accepted})
        self._run_checks()
        self._active_discovery()

    def _note_not_run(self, confirmed: set[str], proposed: set[str]) -> None:
        """Every catalogued invariant is accounted for: one that will not run is shown with the reason."""
        for inv, (kind, _) in CATALOGUE.items():
            if inv in self.plans:
                continue
            why = ("confirmed, but it has no valid check plan" if inv in confirmed else
                   "a human did not confirm it" if inv in proposed else "no valid proposal for this API")
            self.checks[inv] = {"check": kind, "endpoint": "", "status": "not run", "reason": why,
                                "trials": 0, "seconds": 0}
        if skipped := sorted(set(CATALOGUE) - set(self.plans)):
            self.gw.audit.append("invariants_not_run", ids=skipped)
            self._to("PLANNING", f"not run, see the checks table for the reason: {', '.join(skipped)}")

    def _map(self) -> None:
        """Build the API map and the inventory, diff it against the last deploy's, and record both."""
        assert self.snapshot is not None
        path = self.cfg.out_dir / "inventory.json"
        self.recon = build_map(self.cfg, self.client, self.snapshot.version, load_previous(path))
        inv = self.recon.inventory
        replace_file(path, json.dumps(inv.to_dict(), indent=1))
        (self.cfg.out_dir / "openapi.json").write_text(
            json.dumps(self.recon.openapi, indent=1), encoding="utf-8")
        ch = inv.changes
        self.gw.audit.append("inventory", version=inv.version, counts=inv.counts(),
                             telemetry=inv.telemetry.status, documentation=inv.documentation.source,
                             new=ch["new"], changed=sorted(ch["changed"]), removed=ch["removed"],
                             problems=inv.problems, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        counts = {k: v for k, v in inv.counts().items() if v}
        self._to("MAPPING", f"inventory of {len(inv.labels)} API routes: {counts}; telemetry "
                            f"{inv.telemetry.status}, documentation from {inv.documentation.source}")

    def _report(self, nodes: dict[str, dict[str, Any]]) -> None:
        """Shadow / zombie report and the inferred OpenAPI, with what the knowledge graph now knows."""
        assert self.recon is not None
        inv, out = self.recon.inventory, self.cfg.out_dir
        self.recon.openapi = emit_openapi(self.recon.amap, inv.labels, "Inferred API", inv.version, nodes,
                                          {e["endpoint"] for e in inv.excluded})
        replace_file(out / "openapi.json", json.dumps(self.recon.openapi, indent=1))
        report = build_report(inv.to_dict(), load_inventory_policy(), nodes)
        replace_file(out / "inventory_report.json", json.dumps(report, indent=1))
        replace_file(out / "inventory_report.md", to_markdown(report))
        self.gw.audit.append(
            "inventory_report", version=inv.version, actions=report["actions"],
            endpoints=[[e["endpoint"], e["label"], e["recommendation"]["action"]]
                       for e in report["endpoints"]],
            sha256=hashlib.sha256((out / "inventory_report.json").read_bytes()).hexdigest())

    def _ordered(self) -> list[str]:
        """Checks on routes this deploy added or changed first, then all the others."""
        assert self.recon is not None
        first, rest = order_checks(self.plans, self.recon.inventory.prioritised())
        if first:
            self._to(self.state, f"first the checks on new or changed routes: {', '.join(first)}; "
                                 f"then the other {len(rest)}")
        return first + rest

    def _update_knowledge(self, active: bool) -> None:
        assert self.recon is not None and self.snapshot is not None
        confirmed = [(c.id, c.method, c.endpoint) for c in self.rulebook.confirmed()]
        graph = self.knowledge.update(self.recon, self.snapshot.version, self.snapshot.bundle, confirmed,
                                      active)
        last = graph.deployments[-1]
        self.gw.audit.append("knowledge_graph", version=last["version"],
                             active=active, nodes=len(graph.nodes), edges=len(graph.edges),
                             added=len(last["added"]), removed=len(last["removed"]),
                             changed=len(last["changed"]))
        self.rs.set(knowledge=graph.summary())
        self._report(graph.nodes)
        self._to("MAPPING", f"knowledge graph {'with role crawl and introspection ' if active else ''}"
                            f"for {last['version']}: {len(graph.nodes)} nodes, {len(graph.edges)} edges; "
                            f"{len(last['added'])} added, {len(last['removed'])} removed, "
                            f"{len(last['changed'])} changed since the last deploy")

    def _active_discovery(self) -> None:
        """Read-only role crawl and route introspection, after the checks so proofs are not delayed."""
        if self.knowledge.active_due():
            self._to("MAPPING", "discovering per role: crawling as each persona and introspecting routes "
                                "(GET and OPTIONS only)")
            self._update_knowledge(active=True)

    def _await_confirmation(self) -> None:
        self._to("AWAITING_CONFIRM", "waiting for a human to confirm the proposed invariants")
        deadline = time.monotonic() + self.cfg.confirm_wait_s
        while self.rulebook.awaiting_confirmation():
            self.gw.killswitch.check()
            if time.monotonic() > deadline:
                raise TimeoutError("no human confirmed the invariants in time")
            time.sleep(0.2)
        self.rs.set(invariants=[{**v["invariant"], "status": v["status"],
                                 "low_confidence": v["low_confidence"], "decided_by": v["decided_by"]}
                                for v in self.rulebook.data()["items"].values()])

    def _run_checks(self) -> None:
        assert self.ctx is not None and self.snapshot is not None
        for inv in self._ordered():
            plan = self.plans[inv]
            names = VARIATIONS.get(plan.check)
            what = f"variations {', '.join(names)}" if names else "one controlled variation"
            self._to("CHECKING", f"{inv} {plan.check}: normal flow + {what}")
            t0 = time.time()
            verdict = verify(self.ctx, plan)
            self.checks[inv] = {"check": plan.check, "endpoint": plan.endpoint,
                                "status": verdict.status, "reason": verdict.reason,
                                "trials": verdict.trials, "seconds": round(time.time() - t0, 1),
                                **({"variations": verdict.variations} if verdict.variations else {})}
            self.rs.set(waiting_approval=None)
            if verdict.finding:
                if self.first_proof_s is None:
                    self.first_proof_s = round(time.time() - self.t_detect, 1)
                self._to("REPORTING", f"{inv}: violated twice with a passing control; filing a ticket")
                tri = triage([verdict.finding])[0]
                self.tickets.file(tri, plan, self.snapshot.version, time.time() - self.t_detect)
        self._publish()

    def _wait_for_deploy(self) -> watcher.Snapshot | None:
        deadline = time.monotonic() + self.cfg.monitor_timeout_s
        while time.monotonic() < deadline:
            self.gw.killswitch.check()
            snap = watcher.poll(self.client)
            # A poll reads the version and the bundle separately, so a deploy landing in between gives a
            # torn snapshot (old version, new bundle). Accept a change only when a second poll agrees.
            if snap.changed_from(self.snapshot) and watcher.poll(self.client) == snap:
                return snap
            time.sleep(self.cfg.poll_s)
        return None

    def _retest_cycle(self, snap: watcher.Snapshot) -> None:
        old = self.snapshot
        self.snapshot, self.t_detect = snap, time.time()
        self._to("DETECTING", f"deploy detected: {old.version if old else '?'} -> {snap.version} "
                              f"(bundle {'changed' if old and old.bundle != snap.bundle else 'same'})")
        self._to("MAPPING", "re-mapping and diffing the inventory against the last deploy")
        self._map()
        assert self.recon is not None
        ch = self.recon.inventory.changes
        first, _ = order_checks(self.plans, self.recon.inventory.prioritised())
        self._to("MAPPING", f"since {ch['previous_version']}: {len(ch['new'])} new, "
                            f"{len(ch['changed'])} changed, {len(ch['removed'])} removed routes; "
                            f"invariants on them: {', '.join(first) or 'none'}")
        self._update_knowledge(active=False)
        self.ctx = self._context()
        self._to("RETESTING", f"re-running the stored reproduction for {len(self.tickets.open_tickets())} "
                              "open tickets")
        for t in self.tickets.open_tickets():
            result = retest_ticket(self.ctx, self.tickets, t["id"], snap.version)
            self._to("RETESTING", f"{t['id']}: {result}")
        if self.cfg.post_fix_sweep:
            self._sweep()
        self._active_discovery()
        left = len(self.tickets.open_tickets())
        self._to("DONE", f"{len(self.tickets.all()) - left} of {len(self.tickets.all())} tickets resolved"
                         f"; {left} still open")

    def _sweep(self) -> None:
        """Run every check once more on the new build: any finding here is a regression or a
        false positive, and is counted on the scoreboard."""
        assert self.ctx is not None
        self._to("RETESTING", "regression sweep: all invariants on the new build")
        count = 0
        for inv in self._ordered():
            v = verify(self.ctx, self.plans[inv])
            count += 1 if v.status == "finding" else 0
            self.checks[inv]["after_fix"] = v.status
            if v.variations:
                self.checks[inv]["after_fix_variations"] = v.variations
        self.false_positives = count
        self._publish()
