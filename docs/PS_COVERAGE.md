# Problem statement, line by line

Where each point of the TBO problem statement is in the code, which test guards it, and where the demo shows it.
Status words: **done**, **partly** (the gap is named), **not done**. Measured numbers are in
[BENCHMARKS.md](BENCHMARKS.md) and [EXTERNAL_RUNS.md](EXTERNAL_RUNS.md). "Screen" means a view of the control room at
`http://127.0.0.1:8001`.

## 1. What the agents should help decide

| Question | Status | Code | Test | Screen |
|---|---|---|---|---|
| What changed, and what needs testing now | done | `preflight/orchestrator/watcher.py`, `signals.py`, `preflight/planning/planner.py` | `tests/test_signals.py`, `tests/test_run_loop.py` | Deployment timeline |
| Which attacks make sense for each endpoint | done | `preflight/discovery/rules.py`, `preflight/knowledge/knowledge.yaml`, `preflight/planning/explain.py` | `tests/test_knowledge_graph.py`, `tests/test_check_registry.py` | Coverage by class; "Why each check was selected or skipped" |
| Which findings are real | done | `preflight/execution/verifier.py` | `tests/test_checks.py`, `tests/test_finding_quality.py` | Findings |
| How serious a finding is for this business | done | `preflight/triage/triage.py`, `severity.yaml` | `tests/test_triage_reporting.py` | Live map (the three answers on top), Findings |
| When to proceed, slow down, stop or ask a human | done | `preflight/safety/limits.py`, `approval.py`, `killswitch.py` | `tests/test_adaptive_rate.py`, `tests/test_approval.py`, `tests/test_killswitch.py` | Safety |
| Which endpoints are active, zombie or shadow | done | `preflight/inventory/classifier.py` | `tests/test_inventory_labels.py` | API inventory |

## 2. The agent loop

| Stage | Status | How | Code | Test |
|---|---|---|---|---|
| Detect change | done | signed deploy webhook, version poll, front-end bundle diff, new routes in the access log, new hosts | `preflight/orchestrator/hooks.py`, `watcher.py`, `signals.py` | `tests/test_events.py`, `tests/test_watcher.py`, `tests/test_demo_triggers.py` |
| Learn the app, build the inventory | done, with one difference | recorded browser traffic, front-end JavaScript, logs, a read-only crawl as each role, probing for hidden paths. The agent itself does not drive a browser (see section 8) | `preflight/recon/`, `preflight/knowledge/` | `tests/test_recon_coverage.py`, `tests/test_discovery_live.py`, `tests/test_inventory_discovery.py` |
| Plan attacks | done | code picks checks from a fixed catalogue of 35 rules; a model may suggest more | `preflight/discovery/`, `preflight/planning/` | `tests/test_invariant_proposals.py`, `tests/test_live_llm.py` |
| Execute safely | done | every request leaves through one gateway: scope, rate limit, health backoff, approval | `preflight/safety/gateway.py` | `tests/test_gateway.py`, `tests/test_egress_guard.py` |
| Verify | done | the normal flow must pass, then the violation must happen twice on fresh data | `preflight/execution/verifier.py` | `tests/test_checks.py` |
| Triage | done | one ticket per root cause, severity from business impact, owner from a rule or the service inventory | `preflight/triage/` | `tests/test_finding_quality.py` |
| Report | done, not sent | ticket with evidence, impact, severity, owner, fix, `repro.sh`; Jira, Slack and Teams files are written, never sent | `preflight/reporting/tickets.py`, `exports.py` | `tests/test_triage_reporting.py` |
| Retest | done | the stored proof runs again on the next deploy: Resolved, still open, or Reopened | `preflight/reporting/retest.py` | `tests/test_orchestrator_e2e.py` |

## 3. Figure 1, box by box

The first screen of the control room, **Live map**, is this figure with live counts.

| Box in the figure | In Preflight | Status |
|---|---|---|
| CI/CD webhooks | `POST /api/hooks/deploy`, signed with HMAC-SHA256; the demo sends one real event and one forged event | done |
| Traffic logs | access logs for 30 and 90 days, plus new lines while it runs | done, from synthetic log files |
| Front-end bundle diffs | API calls parsed from each bundle and compared | done |
| DNS and certificate watchers | host history and certificate names, compared over time; a new host is listed for a person and never tested | done, from fixture files, no live DNS |
| Orchestrator agent | `preflight/orchestrator/machine.py`: order of work, pause on alarm, resume after restart | done |
| Recon agent and knowledge graph | `preflight/recon/`, `preflight/knowledge/graph.py`, kept across deploys | done |
| Inventory agent | `preflight/inventory/` | done |
| Attack planner | `preflight/planning/planner.py`, `preflight/discovery/rules.py` | done |
| Specialist executors, one per class | 35 checks in 8 classes (`preflight/execution/registry.py`), shown per class on the Coverage screen. They are one executor with a check per rule, not separate processes | done in our way |
| Tools such as ZAP, Nuclei, sqlmap "where useful" | not wrapped: each opens its own connections and would go around the safety gateway. Reason in [SAFETY.md](SAFETY.md) | left out on purpose |
| Safety layer | scope, rate limit, health, credential vault, audit of every request | done |
| Verifier, triage, reporter, retest | see section 2 | done |
| Human reviewer | approves risky check plans, reviews every high or critical finding | done |

## 4. Vulnerability classes

The Coverage screen shows the same list with live results.

| Class | Checks | Not covered |
|---|---|---|
| Access control | INV-02, 03, 07, 18, 32 | records that no journey, log or crawl ever showed an id for |
| Business logic | INV-01, 04, 05, 06, 19, 20, 21, 22, 23, 24, 25 | slow abuse spread over days or accounts, currency and rounding tricks |
| Authentication and sessions | INV-09, 10, 11, 26, 27, 28, 29, 30, 34 | how a session gets stolen (simulated with our own test user), CSRF, single sign-on |
| Injection | INV-12 (SQL), INV-35 (template) | NoSQL, operating-system command and header injection |
| API hygiene | INV-16, 31, 33 | rate limits on endpoints other than login |
| Data exposure | INV-08 | card data (the test app holds none), the target's own log files |
| Server-side risks | INV-13, 14, 15 | server-side requests that leave no trace in the response |
| Zombie and shadow APIs | INV-17, plus the inventory | hosts outside the scope file: listed, never tested |

**Account takeover** gets its own check. INV-30 proves the whole chain in five steps on a disposable test user, and
after the fix it shows the step that stops it (Live map screen, "Account takeover, step by step"). Tests:
`tests/test_identity_checks.py`, `tests/test_ui_views.py`.

## 5. Zombie and shadow inventory

| Asked for | Status | Code | Test |
|---|---|---|---|
| Guess older versions and naming patterns | done, at most 24 reads | `preflight/recon/probe.py` | `tests/test_inventory_discovery.py` |
| Old front-end bundles and mobile builds | done | `preflight/inventory/bundles.py` | `tests/test_inventory_discovery.py` |
| Public archives such as the Wayback Machine | offline file only: the agent cannot reach the internet by design | `preflight/inventory/sources.py` | `tests/test_inventory_discovery.py` |
| Gateway route configs with no matching traffic | done | `preflight/inventory/sources.py` | `tests/test_inventory_labels.py` |
| Old hosts from DNS and certificates | listed for a person, never tested | `preflight/orchestrator/inventory.py` | `tests/test_inventory_discovery.py` |
| Per endpoint: last real traffic, reachable without login, data exposed, difference from the current version, owner, recommendation | done | `preflight/inventory/report.py` | `tests/test_inventory_live.py` |
| OpenAPI document as a by-product (bonus) | done: `out/openapi.json` | `preflight/inventory/openapi_emitter.py` | `tests/test_inventory_live.py` |

## 6. Inputs

| Input in the brief | Used |
|---|---|
| Running portal and API, no documentation | yes |
| Test accounts at several roles in two agencies | yes: `demo/test_accounts.example.yaml`, loaded by the credential vault |
| Recorded traffic (HAR) | yes |
| Access logs, 30 to 90 days | yes, synthetic |
| Deploy events and release notes | yes: the areas a deploy event names are tested first; the notes are kept for people |
| DNS records, certificates | yes, fixture files |
| Application logs | errors only: repeated 5xx on an endpoint moves its checks forward |
| Asset ownership, past findings | yes: owner of a ticket; a repeat of an old finding is marked as a regression |

## 7. Rules of engagement

| Rule | How it is enforced | Test |
|---|---|---|
| Stay within the target list | `scope.yaml` inside a hard limit in code (`preflight/safety/ceiling.py`); the demo tries one address outside it and is refused | `tests/test_ceiling.py`, `tests/test_gateway.py` |
| Only test accounts and synthetic data | the vault loads only the configured accounts; identity checks use disposable users | `tests/test_vault.py`, `tests/test_identity_checks.py` |
| Rate-limit itself; no denial of service, nothing destructive | token bucket, backoff, small fixed request counts per check; pay, cancel, refund, payout and role change need a named human | `tests/test_adaptive_rate.py`, `tests/test_plan_approval.py` |
| Minimum evidence | one control and two reproductions; what a check changes it gives back; personal data is masked | `tests/test_data_minimisation.py`, `tests/test_pii_masking.py` |
| Log every request | hash-chained `out/audit.jsonl`; an edit is detected | `tests/test_audit.py`, `tests/test_safety_adversarial.py` |

## 8. What a strong submission shows

| Point | Where to look |
|---|---|
| Speed | seconds from a deploy to the first proof: BENCHMARKS, "Speed" |
| Depth | 11 business-logic checks and the account-takeover chain |
| Precision | a finding needs a passing control and two reproductions; false positives on the fixed build are in BENCHMARKS |
| Context | INR per attempt from the booking in the evidence. Amounts are synthetic, and assumptions are labelled |
| Safe autonomy | Safety screen: refusals, slow-downs, approvals, kill switch |
| Actionability | ticket, `repro.sh`, exports, automatic retest |
| Discovery and inventory | API inventory screen, `out/inventory.md`, `out/openapi.json` |

## 9. What is not done

- **No blind test by an outsider.** We had nobody to plant bugs for us. On VAmPI, a public app, the first full run
  found 3 of its 9 listed flaws ([EXTERNAL_RUNS.md](EXTERNAL_RUNS.md)).
- **Little evidence about model quality.** One real model has been run ([EXTERNAL_RUNS.md](EXTERNAL_RUNS.md)). On our own
  app and on VAmPI it added no finding that the rules did not have. The default demo replays its recorded answer, and the screen
  calls it a replay.
- **No browser inside the agent.** A browser would open its own connections around the gateway. A person can record a
  session per role with `tools/record_har.py` before a run.
- **Nothing is sent to Jira, Slack or Teams.** The files are written for a person to send.
- **Reset-token expiry** (INV-29) is reported as not testable in one run when the app does not state a lifetime.
- **Logs, DNS and certificates are fixture files.** No real gateway or DNS server is connected.
