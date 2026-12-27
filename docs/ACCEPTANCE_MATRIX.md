# Round 2 acceptance matrix

**Status on 2026-12-27** is in the next section. Sections A to E below it are the plan as written on 2026-12-15 against
commit `0e37b46`. They are kept so that plan and result can be compared: their *Now* column and the files tagged
`[N]` are not today's state. For the problem statement itself, see [PS_COVERAGE.md](PS_COVERAGE.md).

## Status on 2026-12-27

*Done* means the tests named here exist and run in CI. Nobody outside the team has checked the rows.

| Id | Requirement | Status | Tests, or what is missing |
|---|---|---|---|
| R01 | Identity rules | Done: INV-09, 10, 11, 26, 27, 28, 29, 30 and 34 | `test_identity_checks.py` |
| R02 | Identity continuity graph | **Not built.** A prototype is archived. The account-takeover check records its own five steps instead | |
| R03 | Stateful takeover engine | Partly: one full chain (INV-30), proven twice and tried again after the fix. The other two planned chains are single checks (INV-09, INV-11) | `test_identity_checks.py`, `test_ui_views.py` |
| R04 | API discovery at run time | Done | `test_recon_coverage.py`, `test_discovery_live.py` |
| R05 | Shadow and zombie labels | Done | `test_inventory_labels.py`, `test_inventory_live.py` |
| R06 | Tests follow the deploy's changes | Done | `test_orchestrator_e2e.py`, `test_run_loop.py` |
| R07 | Strict live-model answers | Done: a dated live answer passes the same validation unedited and is what the demo replays. See [EXTERNAL_RUNS.md](EXTERNAL_RUNS.md) | `test_live_llm.py`, `test_invariant_proposals.py` |
| R08 | Works with no model | Done: `--llm none` | `test_orchestrator_e2e.py` |
| R09 | Safety gateway | Done | `test_gateway.py`, `test_gateway_hardening.py`, `test_safety_adversarial.py` |
| R10 | Human approval | Done | `test_approval.py`, `test_plan_approval.py`, `test_human_decisions_audit.py` |
| R11 | Evidence check | Done: a server error or a rate limit is never read as clean | `test_finding_quality.py`, `test_checks.py` |
| R12 | Tickets | Done | `test_triage_reporting.py`, `test_finding_quality.py` |
| R13 | Business blast radius | Partly: money per attempt, tenants, roles and resources are on the ticket. There is no separate model | `test_triage_reporting.py` |
| R14 | Suggested fixes | Partly: a text per check (`fixes.yaml`), no code patch | `test_triage_reporting.py` |
| R15 | Retest after a deploy | Done: Resolved, still open, Reopened | `test_orchestrator_e2e.py` |
| R16 | Independent blind evaluation | **Not done.** One public app was run instead, see [EXTERNAL_RUNS.md](EXTERNAL_RUNS.md) | |
| R17 | Docker Compose | Done: image built in CI | `.github/workflows/ci.yml` |
| R18 | Executive view | Done: three answers on the Live map, "unknown" when there is no evidence | `test_ui_views.py` |
| S01 | No automatic approval | Done in code | `test_no_auto_approve.py` |
| S02 | No external target traffic | Done | `test_ceiling.py`, `test_gateway.py` |
| S03 | No destructive wallet action | Changed: the test app now has a wallet, so INV-24 can be tested. A payout needs a named human and moves synthetic money only | `test_plan_scope.py`, `test_checks.py` |
| S04 | No ground-truth access | Done in code | `test_seed_isolation.py` |
| S05 | One network exit | Done | `test_egress_guard.py` |
| S06 | Encoded risky paths are held | Done | `test_gateway_hardening.py` |
| S07 | The agent cannot deploy | Done | `test_ceiling.py` |
| S08 | Personas never share cookies | Done | `test_gateway_hardening.py` |
| S09 | No secrets in any output | Done | `test_redaction.py`, `test_data_minimisation.py` |
| S10 | The model cannot execute | Done | `test_live_llm.py`, `test_invariant_proposals.py` |
| S11 | Synthetic accounts only | Done | `test_vault.py` |
| S12 | Kill switch stops everything | Done | `test_killswitch.py`, `test_gateway_hardening.py` |
| S13 | Tamper-evident audit log | Partly: edits and cuts are detected. Rewriting the log and its head file together, with no run active, is not | `test_audit.py`, `test_stability.py` |

Each requirement is mapped to one module, its source files and its tests. Module details are in
[ROUND2_ARCHITECTURE.md](ROUND2_ARCHITECTURE.md).

## How to read it

| Column | Meaning |
|---|---|
| **Now** | State at commit `0e37b46`: *done*, *partial* or *missing*, from the [audit](ROUND2_BASELINE_AUDIT.md) and the checks in section 3 of the architecture |
| **File tag** | `[K]` keep, `[C]` change, `[N]` new. An `[N]` file does not exist yet |
| **Done when** | The check a reviewer can repeat. Code being written does not count |

Paths are relative to the repo root. `pf/` is short for `preflight/`.

The rows below come from the Round 2 request and the audit, not from the judging criteria.

## A. Round 2 design requirements

| Id | Requirement | Now | Module | Source files | Unit tests | Integration tests | Done when |
|---|---|---|---|---|---|---|---|
| R01 | Three identity invariants | Missing | M1 | `pf/discovery/invariant_schema.py` [C]<br>`pf/execution/identity_checks.py` [N]<br>`specs/invariants.md` [C] | `tests/test_identity_checks.py` [N] | `tests/test_identity_e2e.py` [N] | All seven variations: finding on the vulnerable build, clean on the fixed build |
| R02 | Identity Continuity Graph | Missing | M2 | `pf/identity/graph.py` [N] | `tests/test_identity_graph.py` [N] | `tests/test_identity_e2e.py` [N] | Five rules detected, legitimate histories give no break, export has no secret |
| R03 | Stateful takeover engine | Missing | M3 | `pf/identity/engine.py` [N]<br>`pf/identity/scenarios.py` [N]<br>`pf/identity/session.py` [N]<br>`pf/identity/bindings.py` [N]<br>`pf/identity/identity.yaml` [N] | `tests/test_ato_engine.py` [N] | `tests/test_identity_e2e.py` [N] | Three chains proven twice each with different victims, read-only after the proof |
| R04 | Runtime API discovery | Partial | M4 | `pf/recon/prober.py` [N]<br>`pf/recon/probes.yaml` [N]<br>`pf/recon/js_parser.py` [C]<br>`pf/recon/logs.py` [C]<br>`pf/recon/har_parser.py` [C] | `tests/test_discovery_prober.py` [N] | `tests/test_recon_coverage.py` [C] | All business routes mapped, including one with no prior evidence; no false endpoint |
| R05 | Shadow and zombie classification | Partial | M5 | `pf/inventory/classifier.py` [C]<br>`pf/inventory/evidence.py` [N]<br>`pf/inventory/inventory.yaml` [N] | `tests/test_classifier_evidence.py` [N] | `tests/test_recon_coverage.py` [C] | Every label correct, each with evidence, owner and recommendation |
| R06 | Deployment diff scanning | Missing | M6 | `pf/orchestrator/diff.py` [N]<br>`pf/orchestrator/machine.py` [C]<br>`pf/orchestrator/config.py` [C] | `tests/test_deploy_diff.py` [N] | `tests/test_continuous_deploys_e2e.py` [N] | A vulnerable endpoint added in a third deploy gets a ticket without a restart |
| R07 | Strict live LLM schemas | Partial | M7 | `pf/discovery/llm_schema.py` [N]<br>`pf/llm/router.py` [N]<br>`pf/llm/anthropic.py` [C]<br>`pf/llm/llm.yaml` [C]<br>`pf/safety/scope.live.yaml` [N]<br>`demo/record_live.py` [N] | `tests/test_llm_schema.py` [N]<br>`tests/test_llm_live_client.py` [N] | One supervised live run, recorded | A dated live run passes validation unedited and replaces the fixture |
| R08 | Deterministic fallback | Missing | M8 | `pf/discovery/fallback.py` [N]<br>`pf/discovery/fallback_rules.yaml` [N] | `tests/test_fallback_rules.py` [N] | `tests/test_llm_live_client.py` [N] | All eleven invariants proposed with no model, labelled "rules" everywhere |
| R09 | Safety gateway integration | Partial | M9 | `pf/safety/gateway.py` [C]<br>`pf/safety/reserved_actions.yaml` [C]<br>`pf/safety/limits.yaml` [C] | `tests/test_gateway_policy.py` [N]<br>`tests/test_gateway.py` [K] | `tests/test_live_gateway.py` [C] | Tests for N1 to N4 fail on `0e37b46` and pass after the fix |
| R10 | Human approval | Partial | M10 | `pf/safety/approval.py` [C]<br>`pf/safety/decisions.py` [N]<br>`pf/safety/killswitch.py` [C]<br>`pf/discovery/rulebook.py` [C] | `tests/test_approval.py` [C]<br>`tests/test_decisions.py` [N] | `tests/test_ui_and_bench.py` [C] | 200 concurrent uses of one approval: exactly one succeeds. Every decision is audited with a name |
| R11 | Evidence verification | Partial | M11 | `pf/execution/verifier.py` [C]<br>`pf/execution/evidence.py` [N] | `tests/test_evidence.py` [N] | `tests/test_checks.py` [C] | Every ticket's requests are in the audit log. No 429 or 5xx counts as clean |
| R12 | Ticket generation | Partial | M12 | `pf/reporting/tickets.py` [C]<br>`pf/triage/triage.py` [C]<br>`pf/triage/severity.yaml` [C]<br>`pf/triage/ownership.yaml` [C] | `tests/test_triage_reporting.py` [C] | `tests/test_identity_e2e.py` [N] | Endpoint, owner and curl agree. Ids are unique. An outsider can follow a ticket |
| R13 | Business blast radius | Missing | M13 | `pf/triage/blast_radius.py` [N]<br>`pf/triage/blast_radius.yaml` [N] | `tests/test_blast_radius.py` [N] | `tests/test_identity_e2e.py` [N] | Each figure can be recalculated from the ticket. Assumptions are labelled |
| R14 | Patch recommendations | Partial | M14 | `pf/reporting/patches.py` [N]<br>`pf/reporting/patches.yaml` [N]<br>`pf/reporting/fixes.yaml` [K] | `tests/test_patches.py` [N] | `tests/test_identity_e2e.py` [N] | A template for every variation. Applying it makes the retest pass |
| R15 | Post-deployment retest | Partial | M15 | `pf/reporting/retest.py` [C]<br>`pf/orchestrator/machine.py` [C] | `tests/test_retest_loop.py` [N] | `tests/test_continuous_deploys_e2e.py` [N] | Vulnerable, fixed, broken gives Open, Resolved, Reopened on one ticket |
| R16 | Independent blind evaluation | Missing | M16 | `bench/blind.py` [N]<br>`bench/blind_manifest.schema.json` [N]<br>`bench/score.py` [C]<br>`docs/BLIND_PROTOCOL.md` [N] | `tests/test_blind_eval.py` [N] | Rehearsal with a public manifest | One blind run published, with the manifest hash dated before the run |
| R17 | Docker Compose | Missing | M17 | `Dockerfile` [N]<br>`docker-compose.yml` [N]<br>`.dockerignore` [N]<br>`demo/run_demo.py` [C] | `tests/test_compose_policy.py` [N] | CI job with the demo profile | One command from a fresh clone completes the loop. An outside connection from the agent fails |
| R18 | Executive control room | Partial | M18 | `pf/ui/views.py` [N]<br>`pf/ui/static/executive.html` [N]<br>`pf/ui/server.py` [C]<br>`pf/ui/static/index.html` [C] | `tests/test_ui_executive.py` [N] | `tests/test_ui_and_bench.py` [C] | A new viewer answers the six questions in one minute. Missing data shows "unknown" |

## B. Safety requirements

A failure in this section blocks the submission, whatever the rest of the matrix says.

| Id | Requirement | Now | Module | Source files | Tests | Done when |
|---|---|---|---|---|---|---|
| S01 | **No automatic approval** | Done in code | M10, M17 | `pf/safety/approval.py` [C]<br>`pf/safety/decisions.py` [N]<br>`docker-compose.yml` [N] | `tests/test_no_auto_approve.py` [C]<br>`tests/test_compose_policy.py` [N] | Agent code calls no human-only function. In Docker the agent cannot write decisions |
| S02 | **No external target traffic** | Done | M9, M17 | `pf/safety/scope.yaml` [K]<br>`docker-compose.yml` [N] | `tests/test_gateway.py` [K]<br>`tests/test_gateway_policy.py` [N]<br>`tests/test_compose_policy.py` [N] | `allowed_hosts` is unchanged. The Compose network has no internet route |
| S03 | **No destructive wallet actions** | Not enforced; no wallet exists | M9, M3 | `pf/safety/reserved_actions.yaml` [C]<br>`pf/identity/engine.py` [N]<br>`target/app.py` [C] | `tests/test_gateway_policy.py` [N]<br>`tests/test_ato_engine.py` [N]<br>`tests/test_identity_target.py` [N] | A wallet write is refused even with a valid approval. The target has no such route |
| S04 | **No hidden seed access** | Done in code | M16, M17 | `.dockerignore` [N]<br>`Dockerfile` [N]<br>`bench/blind.py` [N] | `tests/test_seed_isolation.py` [C]<br>`tests/test_compose_policy.py` [N]<br>`tests/test_blind_eval.py` [N] | The agent image has no `seeds/`, `target/` or `bench/` |
| S05 | One network exit | Done | M9 | `pf/safety/gateway.py` [C] | `tests/test_egress_guard.py` [C] | The guard also catches the five forms listed in the audit |
| S06 | Risky requests need a person, including encoded paths | Partial (N2) | M9, M10 | `pf/safety/gateway.py` [C] | `tests/test_gateway_policy.py` [N] | Every encoded form of a reserved path is held or refused |
| S07 | The agent cannot deploy | Missing (N3) | M9 | `pf/safety/reserved_actions.yaml` [C] | `tests/test_gateway_policy.py` [N] | `POST /_deploy` is refused, with no approval option |
| S08 | Personas never share cookies | Missing (N1) | M9, M3 | `pf/safety/gateway.py` [C]<br>`pf/identity/session.py` [N] | `tests/test_gateway_policy.py` [N]<br>`tests/test_live_gateway.py` [C] | A request without credentials carries no cookie after any earlier login |
| S09 | No secrets in any output | Missing | F1 | `pf/safety/redaction.py` [N]<br>`pf/safety/audit.py` [C]<br>`pf/execution/client.py` [C] | `tests/test_redaction.py` [N]<br>`tests/test_audit.py` [C] | Canary secrets appear in no file under `out/` and in no UI response |
| S10 | The LLM has no authority to execute | Done | M7 | `pf/discovery/llm_schema.py` [N]<br>`pf/discovery/invariants.py` [C] | `tests/test_llm_schema.py` [N]<br>`tests/test_invariant_proposals.py` [C] | An answer outside the closed list is rejected. A human sees the catalogue's text |
| S11 | Synthetic accounts only | Missing | M9, M3 | `pf/safety/reserved_actions.yaml` [C]<br>`pf/identity/session.py` [N] | `tests/test_gateway_policy.py` [N] | An identity request that names another address is refused |
| S12 | Kill switch stops everything | Done | M9, M10 | `pf/safety/killswitch.py` [C] | `tests/test_killswitch.py` [C]<br>`tests/test_ato_engine.py` [N] | A stop during a takeover script prevents the next request |
| S13 | Tamper-evident audit log | Partial | M10 | `pf/safety/audit.py` [C]<br>`pf/safety/decisions.py` [N] | `tests/test_audit.py` [C]<br>`tests/test_decisions.py` [N] | Cutting the log at or before the last human decision is detected |

## C. Requirements carried over

| Id | Requirement | Now | Module | Source files | Tests | Done when |
|---|---|---|---|---|---|---|
| C01 | INV-01 to INV-08 preserved | Done | M1, F3 | `pf/execution/checks.py` [C] | `tests/test_checks.py` [C] | Same verdicts as `0e37b46` on both builds, apart from the two corrections below |
| C02 | INV-06 tests each skipped step | Partial | F3 | `pf/execution/checks.py` [C] | `tests/test_checks.py` [C] | A refund without a cancel is reported |
| C03 | INV-08 files separate, correct findings | Partial | F3, M12 | `pf/execution/checks.py` [C]<br>`pf/reporting/tickets.py` [C] | `tests/test_checks.py` [C]<br>`tests/test_triage_reporting.py` [C] | The debug route and the booking data leak are two tickets with the right owners |
| C04 | Passing control plus two independent reproductions | Partial | M11 | `pf/execution/verifier.py` [C] | `tests/test_evidence.py` [N] | Trial 2 uses a new login in all eleven checks |
| C05 | Several endpoints per invariant | Missing | F4 | `pf/discovery/invariants.py` [C]<br>`pf/discovery/rulebook.py` [C]<br>`pf/planning/planner.py` [C] | `tests/test_invariant_proposals.py` [C] | Two endpoints under one invariant are confirmed and ticketed separately |
| C06 | Plans match what the human confirmed | Partial | F5 | `pf/planning/planner.py` [C] | `tests/test_invariant_proposals.py` [C] | A plan with an unconfirmed endpoint is rejected |
| C07 | The run survives a target outage | Missing | F2 | `pf/orchestrator/machine.py` [C]<br>`pf/orchestrator/watcher.py` [C] | `tests/test_resilience.py` [N] | A restart during the run does not end it |
| C08 | Offline judge demo | Done | M8, M17 | `demo/run_demo.py` [C]<br>`demo/recordings/propose_invariants.json` [C] | `tests/test_orchestrator_e2e.py` [C] | The demo passes with no network, and fails if an expected finding is missing |
| C09 | AI source always labelled | Partial | M7, M8, M18 | `pf/llm/router.py` [N]<br>`pf/ui/views.py` [N] | `tests/test_llm_live_client.py` [N]<br>`tests/test_ui_executive.py` [N] | Screen, audit log and benchmark show the same source |
| C10 | OpenAPI as a by-product | Done | M4 | `pf/inventory/openapi_emitter.py` [C] | `tests/test_recon_coverage.py` [C] | Identity routes appear with their labels |
| C11 | Honest benchmark | Partial | M16 | `bench/score.py` [C] | `tests/test_ui_and_bench.py` [C]<br>`tests/test_blind_eval.py` [N] | Scored by evidence. A failed run never replaces published numbers |
| C12 | Synthetic target has identity features | Missing | Section 8 | `target/app.py` [C]<br>`target/store.py` [C]<br>`target/bugs.py` [C]<br>`target/gen_data.py` [C] | `tests/test_identity_target.py` [N]<br>`tests/test_target_bugs.py` [C] | Each new weakness can be exploited on the vulnerable build and is blocked on the fixed build |

## D. Design items requested for every module

All 18 modules define the nine requested items.

| Item | Where |
|---|---|
| Responsibilities, inputs, outputs | Listed first in each module |
| Typed interfaces | Python or YAML block in each module |
| Error conditions | "Error conditions" |
| Security boundaries | "Security boundaries", plus section 4 of the architecture |
| Unit and integration tests | Named in each module and in the tables above |
| Acceptance criteria | "Acceptance" in each module, and "Done when" above |

## E. Evidence needed to mark a row as done

1. The named tests exist and pass on a stated commit.
2. The full suite and `ruff` pass on the same commit.
3. For a fixed defect, the new test was seen to fail on the old code.
4. Numbers state the date, the commit and the number of runs.
5. The row was checked by someone other than the author.
