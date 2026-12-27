# Preflight

**VoyageHack 4.0 · Fraud Prevention & Security: Agentic Real-Time DAST**

[![ci](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml/badge.svg)](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml)
· Repo: <https://github.com/hazelmayank/preflight-dast>

Preflight is a release-safety verification harness for a B2B travel platform. When a deploy lands it
detects the change, maps the API with no spec, and **proposes which business rules apply to which
endpoints**: the team's own rules always, and a language model if you switch one on. A human confirms
them. Each rule becomes a deterministic property check: run the normal flow, make one controlled
variation, assert the safe behaviour. A finding is declared only by code, after the violation
**reproduces twice against a passing control**. It is then priced in business terms, routed to an
owner, and **auto-retested after the fix**. Everything runs only against local test apps with synthetic
data, through one safety gateway (scope allowlist, rate limit, human approval queue, kill switch,
hash-chained audit log).

> **Status (27 December 2026): complete, runs end to end, offline.** 35 catalogued rules (`INV-01` to `INV-35`)
> in the 8 classes of the problem statement, and a control room that shows the brief's reference architecture live.
> Account takeover is proven step by step. On our own app it finds 27 of 28 planted issues with no false
> positives. On VAmPI, a public app we did not write, the first full run found 3 of 9.
>
> Start here: [problem statement, line by line](docs/PS_COVERAGE.md) · [benchmarks](docs/BENCHMARKS.md) ·
> [runs on third-party software](docs/EXTERNAL_RUNS.md) · [safety](docs/SAFETY.md)

## Quickstart

```bash
cp .env.example .env   # optional overrides
make install        # python deps (3.11+)
make test           # 1,400+ tests incl. egress / seed-isolation / no-auto-approve / ceiling guards
make demo           # the full loop, offline, about 100 s; prints a scoreboard
make demo-live      # same, keeps the control room up at http://127.0.0.1:8001 (Ctrl-C to stop)
make demo-live MANUAL=1   # no scripted operator: you confirm and approve in the UI
make bench          # recall/precision/F1 against bench/ground_truth.yaml (synthetic)
make bench-perf     # run the demo 3 times; median/min/max of every metric (out-perf/perf.json)
make bench-perf COMPARE=bench/baseline.json   # before/after table against the committed baseline
make up             # start target + control room via Docker Compose
make reset          # reset only synthetic demo data and runtime outputs
```

Every run writes `out/metrics.json`: wall time, time per orchestrator state, deploy → detected /
first proof / checks done for each deploy, requests sent and held, and peak memory.

**What `make demo` does (about 100 s; it fails if it takes over 300 s):** starts the
synthetic target and the control room, then ships four deploys and reacts to each one.

1. `v1.0.0` (vulnerable): detects it, maps 39 endpoints with no spec (two *zombie*, the v0 booking read and
   the retired supplier callback; two *shadow*, the debug route and the supplier webhook), replays the
   recorded LLM proposals, adds the checks that the `knowledge.yaml` rules propose, waits for a human to
   confirm them, runs them and files tickets.
2. `v1.1.0` (every planted bug fixed): re-runs each stored reproduction, closes the tickets, then sweeps
   every check on the fixed build (0 false positives).
3. `v1.2.0`, announced by a signed CI/CD webhook with release notes (a forged one is refused): two new
   endpoints, each with a planted bug. A new host also appears in the DNS inventory: it is listed, never tested.
4. `v1.3.0`: fixes those two, but a refactor brings the refund bug back (its ticket reopens) and adds a
   refund race.

After the first round of checks it crawls the reads as each role and introspects the routes (read-only,
about 100 requests), and it keeps the application knowledge graph up to date for every deploy. Output:
`out/tickets/*.md`, `out/audit.jsonl`, `out/openapi.json` (generated from traffic, no spec),
`out/knowledge_graph.json`, `out/inventory.md` (zombie, shadow and unproven endpoints, see
`docs/INVENTORY.md`) and `docs/BENCHMARKS.md`.

The scripted stand-in for the human is called `demo-operator` and is announced on screen. It lives in
`demo/`, outside the agent package.

## Architecture

The proposal step (dashed) only **proposes**. Deterministic steps (solid) decide. Every request leaves
through the gateway.

```mermaid
flowchart LR
    T["Change watcher<br/>version + JS bundle hash"] --> O["Orchestrator<br/>state machine"]
    O --> R["Recon<br/>bundle · HAR · logs, no spec"]
    R --> I["Inventory<br/>active / zombie / shadow + OpenAPI"]
    R --> KG["Knowledge graph<br/>roles · tenants · params · workflows<br/>kept across deploys"]
    R --> P["Proposer<br/>team rules, optional LLM:<br/>which rule, which endpoint"]
    P --> V1{{"schema validation<br/>+ catalogue check"}}
    V1 --> H{{"Human confirms<br/>(low confidence queued)"}}
    H --> PL["Planner<br/>code: one plan per confirmed invariant"]
    PL --> G
    subgraph G["Safety gateway: single egress"]
        direction TB
        g1["scope allowlist + policy SHA-256"] --> g2["rate limit + health backoff"]
        g2 --> g3["approval queue + kill switch"]
        g3 --> g4["hash-chained audit.jsonl"]
    end
    G --> X["Property checks<br/>normal flow + one variation"]
    X --> VF["Verifier<br/>2x reproduction + control"]
    VF --> TR["Triage<br/>dedupe · severity · owner"]
    TR --> RP["Ticket<br/>evidence · impact · fix · curl"]
    RP --> RT["Retest after fix<br/>auto-close"]
    RT -.-> O

    classDef llm fill:#fff4d6,stroke:#c98a00,stroke-dasharray: 5 3;
    classDef det fill:#e6f0ff,stroke:#2d5fa8;
    classDef gate fill:#e7f7ea,stroke:#1f7a3a,stroke-width:2px;
    class P llm;
    class T,O,R,I,KG,V1,H,PL,X,VF,TR,RP,RT det;
    class G gate;
```

### The worked example: one deploy, one finding, one fix

```mermaid
sequenceDiagram
    autonumber
    participant CI as CI/CD (demo)
    participant O as Orchestrator
    participant L as Proposer (rules + recorded replay)
    participant H as Human
    participant G as Safety gateway
    participant T as Target app
    CI->>T: deploy v1.0.0
    O->>G: GET /_version, bundle
    G->>T: (in scope, audited)
    O->>O: map endpoints, label zombie/shadow
    O->>L: which invariants apply where?
    L-->>O: INV-01 refund <= amount paid on POST /bookings/{id}/refunds
    O->>O: validate against catalogue and API map
    H->>O: confirm invariants
    O->>G: normal flow: book, pay, cancel, refund = amount paid
    G-->>H: pay / cancel / refund held for approval
    H->>G: approve (named human, single use)
    G->>T: sends, then control passes (HTTP 200)
    O->>G: variation: refund = 2x amount paid
    G->>T: accepted (HTTP 200) = violation 1
    O->>G: repeat on a fresh booking
    G->>T: accepted again = violation 2
    O->>O: 2x + passing control = finding, triage, ticket
    CI->>T: deploy v1.1.0 (fix)
    O->>G: detect change, re-run stored reproduction
    G->>T: variation now rejected, normal flow still passes
    O->>O: ticket Resolved
```

### Orchestrator states

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> DETECTING: new version, bundle API calls, CI webhook or new route in traffic
    DETECTING --> MAPPING: deploy event stored (out/events.json)
    MAPPING --> PROPOSING: API map + diff against the last accepted inventory
    PROPOSING --> AWAITING_CONFIRM: only new or changed proposals need a person
    PROPOSING --> PLANNING: nothing new to decide
    AWAITING_CONFIRM --> PLANNING: human confirmed
    AWAITING_CONFIRM --> STOPPED: first deploy not confirmed in time
    PLANNING --> CHECKING: changed endpoints first (money, PII, privilege, hints, 5xx)
    CHECKING --> REPORTING: proven finding
    REPORTING --> CHECKING
    CHECKING --> RETESTING: retest open tickets, then regression sweep
    RETESTING --> MONITORING: tickets Resolved / Reopened
    MONITORING --> DETECTING: next change
    MONITORING --> STOPPED: Ctrl-C, SIGTERM or stop()
    DETECTING --> PAUSED_SAFETY: kill switch
    CHECKING --> PAUSED_SAFETY
    RETESTING --> PAUSED_SAFETY
    PAUSED_SAFETY --> DETECTING: a named person releases it; the cut-off deploy is redone
    PAUSED_SAFETY --> STOPPED: integrity stop (tamper, policy refused)
    STOPPED --> [*]: restart with the same out/ resumes
```

### What counts as a finding

```mermaid
flowchart TD
    A["Trial 1: normal flow + one variation"] --> B{"Normal flow<br/>behaved correctly?<br/>(negative control)"}
    B -- no --> I1["inconclusive: not reported"]
    B -- yes --> C{"Variation violated<br/>the invariant?"}
    C -- no --> K["rejected: invariant held"]
    C -- yes --> D["Trial 2: fresh state, same variation"]
    D --> E{"Violated again,<br/>the same way?"}
    E -- no --> I2["inconclusive: not reported"]
    E -- yes --> F["confirmed: one ticket per root cause"]
    F --> G{"High or critical?"}
    G -- yes --> H["Needs Review: a named human<br/>confirms or rejects (audited)"]
    G -- no --> T["Ticketed: owner, exports"]
    H -- confirmed --> T
```

A request the policy refuses (approval denied or not decided, out of scope, kill switch) makes the check
`blocked_by_policy`: like `inconclusive`, it opens no ticket and never counts as clean. Each ticket has a
root-cause key (kind, owning team, cause), severity with its reasons and a CVSS-style vector, confidence,
scope (tenants, roles, resources), expected vs actual, a `repro.sh` that rebuilds the prior state with
placeholder credentials, and a history of every status change with the deploy version. Exports for Jira,
Slack and Teams are written to `out/exports/` once a ticket is Ticketed; nothing is sent.

## The property checks

35 invariants, INV-01 to INV-35, all in [specs/invariants.md](specs/invariants.md) (team-authored). They
cover money and booking rules (refund never above the amount paid, no double refund, server-set price),
access control (tenant isolation, role boundary, ownership), identity (password reset, e-mail change, session
revocation and the full account-takeover chain, INV-30), injection, server-side requests, data exposure and
old API versions. Each check is a normal flow plus **one** controlled variation that asserts the safe
behaviour holds on our own app. It is a property check, not a payload library.

## Sample ticket (generated by `make demo`)

```
INV-01: POST /api/v1/bookings/{booking_id}/refunds violates 'refund_bound'
Status: Resolved · Severity: critical · Owner: payments-team (payments@waypoint.test)
Impact: INR 4,428 per attempt; about INR 44,280/day at an assumed 10 attempts/day
        (assumption, not TBO data)
Evidence (reproduced 2x, control passed):
  normal flow  admin@acme.test  POST .../BK-3001/refunds {"amount": 4428.0}  -> 200
  violation    admin@acme.test  POST .../BK-3002/refunds {"amount": 8856.0}  -> 200  (2x the amount paid)
  violation    admin@acme.test  POST .../BK-3003/refunds {"amount": 8856.0}  -> 200  (fresh booking)
Reproduce:  curl -s -X POST 'http://127.0.0.1:8000/api/v1/bookings/BK-3002/refunds' \
              -H 'Authorization: Bearer $TOKEN' -H 'Content-Type: application/json' \
              -d '{"amount": 8856.0, "reason": "customer request"}'
Suggested fix: Validate refund.amount <= booking.amount_paid on the server; reject with 400.
History: opened (v1.0.0, reproduced 2x) -> resolved (v1.1.0: invariant holds, normal flow still passes)
```

## Safety (built first; 20% of the score)

| Rule | Where | Enforced by |
|---|---|---|
| Single egress | `preflight/safety/gateway.py` is the only network I/O | `tests/test_egress_guard.py` (AST) fails the build on any other `requests`/`httpx`/`urllib`/`aiohttp`/`socket` import |
| Hard ceiling | `ceiling.py`: loopback or the Compose `target` service, port 8000 | `scope.yaml` may only narrow it; a wider config stops the gateway at start-up (`tests/test_ceiling.py`) |
| Scope allowlist | `scope.yaml`, localhost only | one canonical URL is checked, approved and sent; refusals audited; SHA-256 of policy files trips the kill switch on tamper |
| LLM channel | separate allowlist, **empty by default** | the demo never needs it; a live model needs its own scope file (`demo/live.scope.yaml`), and only `POST https://api.anthropic.com/v1/messages` and `POST https://api.groq.com/openai/v1/chat/completions` can ever be reached |
| Rate limit + backoff | `limits.yaml` | token bucket; exponential backoff on p90 latency or 5xx rate |
| Human approval | `reserved_actions.yaml` | pay / cancel / refund / role change / supplier callback held; approval is bound to the exact request and caller, single use, expiring, and names the person in the audit log |
| No auto-approve | `approval.py`, `rulebook.py` | `tests/test_no_auto_approve.py` fails the build if agent code approves or confirms |
| Kill switch | in-memory flag + `out/KILL` | checked before every send and during every wait |
| Audit | `out/audit.jsonl` | hash chain; secrets redacted; prompt version and model logged per LLM action |
| Synthetic only, blind-ready | `seeds/` is defender-owned | `tests/test_seed_isolation.py` fails the build if `preflight/` reads `seeds/` or `target/` |

Details: [docs/SAFETY.md](docs/SAFETY.md).

## Benchmarks (seeded synthetic target)

Measured on commit `f270162`, 2026-12-27: three demo runs from a fresh clone, all passed. Times are the median of the
three (`bench/results/perf_f270162.json`), the rest is the same in every run:

| Metric | Result |
|---|---|
| Seeded issues found (`bench/ground_truth.yaml`, synthetic) | **27 / 28** (only miss: `S26` reset token expiry — clock not movable) |
| Planted scenarios (`bench/scenarios.yaml`) | **12 / 12** (caught on `v1.0.0`–`v1.3.0`) |
| Precision / F1 | **100%** (`39/39` matched, `0` unmatched) / **0.9818** |
| False positives on the fixed build | **0** |
| Deploy to first proof | **4.9 s** (4.8 to 5.2) |
| Whole demo, four deploys | **100.6 s** (99.5 to 100.9) |
| Tickets auto-closed after the fix | **37 / 39** (2 open from `v1.3.0` refactor) |
| Out-of-scope requests sent | **0** |
| Audit chain valid | **True** (about 3,490 entries) |

Full table, per-check results and every miss: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Limitations (stated before a judge asks)

- **Not blind.** The target and its seeded issues were written by the team that built the agent. These
  numbers are a regression score. Nobody outside the team has planted bugs for us, and OWASP crAPI has not
  been run.
- **Lower coverage on other apps.** On VAmPI the whole loop ran from a config file and a recording of two users,
  and the first run found 3 of the 9 flaws in its README ([docs/EXTERNAL_RUNS.md](docs/EXTERNAL_RUNS.md)).
- **The default demo replays one real model answer; it does not call a model.** The recording
  (`demo/recordings/live/`) is the unedited answer that `openai/gpt-oss-120b` gave through Groq on 2026-12-27,
  mistakes included. The UI, the audit log and the benchmarks call it a replay. For a live call, set
  `GROQ_API_KEY` or `ANTHROPIC_API_KEY` and run `python -m demo.run_demo --llm groq` (or `anthropic`). The model
  sees endpoint, field and parameter names, never values, and can only name a catalogued check for a known
  endpoint. A check that only the model named waits for its own human decision.
- **The model added no finding of its own.** In that run 24 of its suggestions matched our rules, 3 were refused by
  validation, and the 3 that only the model made ended inconclusive. On VAmPI it suggested 12 checks and all of them ended
  inconclusive. This is a small sample, not a quality claim
  ([docs/EXTERNAL_RUNS.md](docs/EXTERNAL_RUNS.md)).
- **No model is needed.** `python -m demo.run_demo --llm none` runs the same loop on the team's
  `knowledge.yaml` rules alone. If a model fails in the middle of a run, the run goes on with those rules and
  the earlier decisions, and the UI says so.
- **Known gaps in coverage.** NoSQL, command and header injection and CSRF have no check. Reset token
  expiry (`S26`) has a check but is not proven in one run. INV-04 and INV-07 are clean on the vulnerable
  build because the target already enforces those rules.
- Recon reads a regex-parsed bundle, a recorded HAR and logs. The knowledge graph adds a read-only
  role crawl of the bundle's calls and OPTIONS introspection (see `docs/KNOWLEDGE_GRAPH.md`); there is
  no headless browser.
- Reserved actions (pay, cancel, refund, payout and similar) need a named human. In the demo a person
  approves each check plan once, with a fixed request budget; the scripted `demo-operator` does it.
- Severity amounts are assumptions for the synthetic app, not TBO figures.

## Layout

```
preflight/   agent: safety (gateway, approvals, kill switch, audit), recon (bundle, HAR, logs, role
             crawl, introspection, router dump), inventory, knowledge (application graph),
             discovery (invariant schema, proposer, rulebook), llm, planning, execution (flow,
             35 checks, verifier), triage, reporting, orchestrator, ui
target/      synthetic B2B travel API (FastAPI), vulnerable/fixed deploys, traffic generator
specs/       invariants.md: the team-authored property checks
seeds/       defender-only ground truth (git-ignored)
demo/        make demo runner, config, recorded LLM responses
bench/       scorer that compares tickets with the ground truth
tests/       unit tests, live end-to-end tests, and the build-failing guards
docs/        PS_COVERAGE, ARCHITECTURE, SAFETY, BENCHMARKS, EXTERNAL_RUNS, DEMO_SCRIPT, KNOWLEDGE_GRAPH,
             INVENTORY, Round 2 design: ROUND2_ARCHITECTURE, ROUND2_BASELINE_AUDIT, IDENTITY_THREAT_MODEL, ACCEPTANCE_MATRIX
tools/       optional helpers run by a person, outside the agent (per-role browser HAR recorder)
```

## Ownership

Each member owns, and can explain end to end, their modules. See `docs/ARCHITECTURE.md`.
