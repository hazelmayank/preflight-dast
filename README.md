# Preflight

**VoyageHack 4.0 · Fraud Prevention & Security: Agentic Real-Time DAST**

[![ci](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml/badge.svg)](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml)
· Repo: <https://github.com/hazelmayank/preflight-dast>

Preflight is a release-safety verification harness for a B2B travel platform. When a deploy lands it
detects the change, maps the API with no spec, and has an LLM **propose which business invariants
apply to which endpoints**. A human confirms them. Each invariant becomes a deterministic property
check: run the normal flow, make one controlled variation, assert the safe behaviour. A finding is
declared only by code, after the violation **reproduces twice against a passing control**. It is then
priced in business terms, routed to an owner, and **auto-retested after the fix**. Everything runs
only against our own synthetic target, through one safety gateway (scope allowlist, rate limit,
human approval queue, kill switch, hash-chained audit log).

Round 2 focuses on **identity compromise**: password reset abuse, email change without fresh proof,
sessions that survive logout, and copied-cookie replay. These are broken business rules, not bad
inputs, so payload scanners miss them. For an email-change bug Preflight chains the steps into a
**full account takeover** on a disposable synthetic victim and stops at a read-only proof.

> **Status: Round 2, runs end to end.** 11 property checks (3 of them identity checks), recorded-replay
> LLM with a rule-based planner, minimal control room. Honest numbers and limits are in
> [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Quickstart

```bash
make install        # python deps (3.11+)
make test           # 799 tests incl. the egress / seed-isolation / no-auto-approve guards
make demo           # the full loop, offline, about 2 minutes; prints a scoreboard
make demo-live      # same, keeps the control room up at http://127.0.0.1:8001 (Ctrl-C to stop)
make demo-live MANUAL=1   # no scripted operator: you confirm and approve in the UI
```

**What `make demo` does (about 2 minutes):** starts the synthetic target and the control room,
simulates a deploy of `v1.0.0` (vulnerable), detects it, maps the API and builds an inventory (the
legacy v0 route is *zombie*: documented, deployed and silent for 30 days of complete logs; the debug and
webhook routes are *shadow*: live but undocumented), replays the recorded LLM proposals, waits for a
human to confirm the invariants, runs 11 checks (8 produce proven findings, 3 of them identity
findings and 2 of those full account takeovers), files 8 tickets, then
"ships" `v1.1.0` (fixed), detects it, re-runs each stored reproduction and closes all 8 tickets, and
finally sweeps every check on the fixed build (0 false positives). After the first round of checks it
crawls the reads as each role and introspects the routes (read-only, about 100 requests), and it keeps
the application knowledge graph up to date for both deploys. Output: `out/tickets/*.md`,
`out/audit.jsonl`, `out/openapi.json` (inferred from discovery, each part marked confirmed or
inferred), `out/inventory.json`, `out/inventory_report.md` (shadow and zombie routes with owner and
recommendation),
`out/knowledge_graph.json` and `docs/BENCHMARKS.md`. On 2026-12-24 a run at commit `2fbd03f` took
126 s, against 66 s on 2026-12-15 before the identity checks were added.

The scripted stand-in for the human is called `demo-operator` and is announced on screen. It lives in
`demo/`, outside the agent package.

## Architecture

LLM steps (dashed) only **propose**. Deterministic steps (solid) decide. Every request leaves
through the gateway.

```mermaid
flowchart LR
    T["Change watcher<br/>version + JS bundle hash"] --> O["Orchestrator<br/>state machine"]
    O --> R["Recon<br/>bundle · HAR · logs, no spec"]
    R --> I["Inventory<br/>documented active / shadow / zombie<br/>candidate / unknown + deploy diff"]
    R --> KG["Knowledge graph<br/>roles · tenants · params · workflows<br/>kept across deploys"]
    R --> P["Invariant proposer<br/>LLM: which invariant, which endpoint"]
    P --> V1{{"schema validation<br/>+ catalogue check"}}
    V1 --> H{{"Human confirms<br/>(low confidence queued)"}}
    H --> PL["Planner<br/>LLM: one plan per invariant"]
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
    class P,PL llm;
    class T,O,R,I,KG,V1,H,X,VF,TR,RP,RT det;
    class G gate;
```

### The worked example: one deploy, one finding, one fix

```mermaid
sequenceDiagram
    autonumber
    participant CI as CI/CD (demo)
    participant O as Orchestrator
    participant L as LLM (recorded replay)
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
    IDLE --> DETECTING: poll /_version + bundle hash
    DETECTING --> MAPPING: deploy detected
    MAPPING --> PROPOSING: API map + inventory ready
    PROPOSING --> AWAITING_CONFIRM: proposals validated
    AWAITING_CONFIRM --> PLANNING: human confirmed
    AWAITING_CONFIRM --> DONE: no confirmation in time
    PLANNING --> CHECKING: one plan per invariant
    CHECKING --> CHECKING: next invariant (waits on approvals)
    CHECKING --> REPORTING: proven finding
    REPORTING --> CHECKING
    CHECKING --> MONITORING: all checks run
    MONITORING --> DETECTING: new deploy
    DETECTING --> MAPPING: re-map, diff
    MAPPING --> RETESTING: retest open tickets
    RETESTING --> DONE: tickets Resolved / Reopened
    IDLE --> PAUSED_SAFETY: kill switch / policy tamper
    DETECTING --> PAUSED_SAFETY
    CHECKING --> PAUSED_SAFETY
    RETESTING --> PAUSED_SAFETY
    PAUSED_SAFETY --> [*]: human releases, restarts
    DONE --> [*]
```

### What counts as a finding

```mermaid
flowchart TD
    A["Trial 1: normal flow + one variation"] --> B{"Normal flow<br/>behaved correctly?<br/>(negative control)"}
    B -- no --> I1["inconclusive: not reported"]
    B -- yes --> C{"Variation violated<br/>the invariant?"}
    C -- no --> K["clean: invariant held"]
    C -- yes --> D["Trial 2: fresh state, same variation"]
    D --> E{"Violated again?"}
    E -- no --> I2["inconclusive: not reported"]
    E -- yes --> F["FINDING: ticket filed"]
```

## The 11 property checks

From [specs/invariants.md](specs/invariants.md) (team-authored): INV-01 refund never exceeds amount
paid, INV-02 tenant isolation on read, INV-03 role boundary, INV-04 charged price equals quote,
INV-05 no double refund, INV-06 valid state transitions, INV-07 ownership required to modify,
INV-08 no sensitive-field exposure. Each check is a normal flow plus **one** controlled variation
that asserts the safe behaviour holds on our own app. It is a property check, not a payload library.

The identity checks added in Round 2:

| Check | Rule | Variations |
|---|---|---|
| INV-09 `recovery_binding` | a reset token works only for its own account, once | `swapped_account`, `reused_token` |
| INV-10 `identity_change_proof` | an email change needs fresh proof and confirmation from the new address | `no_fresh_proof`, `unconfirmed_change` |
| INV-11 `session_revocation` | logout, password change and reset end copied sessions | `after_logout`, `after_password_change`, `after_reset` |

Every identity trial uses a new synthetic victim that owns nothing. Reset confirmation, email change
and password change each need a human approval. Cookie and token theft are simulated, and the ticket
says so. A missing endpoint, a denied approval, no free victim, or a 429/5xx answer is inconclusive,
never clean.

## Sample takeover chain (INV-10, generated by `make demo`)

```
INV-10: PATCH /api/v1/agency/profile/email violates 'identity_change_proof'
Status: Resolved · Severity: critical · Owner: identity-and-access (iam@waypoint.test)
Impact: an attacker can take over another user's account: in both trials the attacker's own login
        returned the victim's user id
Violation (no_fresh_proof, trial 1; trial 2 repeats it on a fresh victim):
  attacker  PATCH /api/v1/agency/profile/email            -> 200  (copied session, no password)
  attacker  POST  /api/v1/auth/password-reset/request     -> 202  (to the attacker's address)
  attacker  GET   /_mail/messages                         -> 200  (the attacker's own inbox)
  attacker  POST  /api/v1/auth/password-reset/confirm     -> 200
  attacker  POST  /api/v1/auth/login                      -> 200
  attacker  GET   /api/v1/me                              -> 200  (the victim's account: stop here)
Simulated: the test copied the victim's session cookie and CSRF token; how they could be stolen was
           not tested.
Suggested fix: Require the current password (or a recent step-up) before an email change, keep the
               old address active until the new one confirms a single-use link, and notify the old address.
```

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
| LLM channel | separate allowlist, **empty by default** | the demo never needs it; live mode needs an explicit `llm_hosts` entry, and only `POST https://api.anthropic.com/v1/messages` can ever be reached |
| Rate limit + backoff | `limits.yaml` | token bucket; exponential backoff on p90 latency or 5xx rate |
| Human approval | `reserved_actions.yaml` | pay / cancel / refund / role change / supplier callback / reset confirmation / email change / password change held; approval is bound to the exact request and caller, single use, expiring, and names the person in the audit log |
| No auto-approve | `approval.py`, `rulebook.py` | `tests/test_no_auto_approve.py` fails the build if agent code approves or confirms |
| Kill switch | in-memory flag + `out/KILL` | checked before every send and during every wait |
| Audit | `out/audit.jsonl` | hash chain; secrets redacted; prompt version and model logged per LLM action |
| Synthetic only, blind-ready | `seeds/` is defender-owned | `tests/test_seed_isolation.py` fails the build if `preflight/` reads `seeds/` or `target/` |

Details: [docs/SAFETY.md](docs/SAFETY.md).

## Benchmarks (seeded synthetic target)

One run of `make demo` at commit `2fbd03f`, 2026-12-24. An earlier run that day on the same code
matched every row except requests sent (624):

| Metric | Result |
|---|---|
| Proven findings | **8** (3 identity, 2 of them full account takeovers) |
| Seeded issues found | **7 / 20** on the private seed list (S01, S04, S08, S09, S15, S17, S19) |
| Findings that match a seeded issue | 8 of 8 |
| False positives on the fixed build | 0 |
| Deploy to first proof | 5.8 s (also 5.8 s in the earlier run; it varies between runs) |
| Tickets auto-closed after the fix | 8 / 8 |
| Out-of-scope requests sent | 0 |
| Requests sent / held for approval | 630 / 100 |

The identity checks also proved target bugs S21 to S25. They are not in the recall figure because
the private seed list still covers S01 to S20 only.

Full table, per-check results and every miss: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Limitations (stated before a judge asks)

- **Not blind.** The target and its seeded issues were written by the team that built the agent. These
  numbers are a regression score. The planned blind runs (OWASP crAPI, VAmPI, a teammate-seeded app)
  have **not** been run.
- **The LLM step is a replay of hand-authored fixtures** in `demo/recordings/`, labelled as such in the
  UI, the audit log and the benchmarks. Model quality is unmeasured. A live Anthropic provider exists
  but is untested against the real API and is closed by default.
- **Recall is 7/20 on the seed list.** Injection and server-side classes (SSRF, file upload) are out
  of scope; Round 2 goes deep on business logic and identity instead. INV-04, 06 and 07 are clean on
  the vulnerable build because the target already enforces those rules. The seed list has not yet
  been extended with the identity bugs S21 to S28.
- **Identity attacks are simulated where they would need theft.** Copied cookies and tokens are
  taken from our own synthetic sessions; how they could be stolen is not tested, and tickets say so.
- **The live LLM is not the default yet**, and no one outside the team has planted bugs blind. Both
  are next.
- Recon reads a regex-parsed bundle, a recorded HAR and logs. The knowledge graph adds a read-only
  role crawl of the bundle's calls and OPTIONS introspection (see `docs/KNOWLEDGE_GRAPH.md`); there is
  no headless browser.
- Each state-changing step needs a human approval (100 in the demo, scripted by `demo-operator`).
- Severity amounts are assumptions for the synthetic app, not TBO figures.

## Layout

```
preflight/   agent: safety (gateway, approvals, kill switch, audit), recon (bundle, HAR, logs, role
             crawl, introspection, router dump), inventory, knowledge (application graph),
             discovery (invariant schema, proposer, rulebook), llm, planning, execution (flow,
             11 checks incl. identity_checks, verifier), identity (synthetic personas), triage,
             reporting, orchestrator, ui
target/      synthetic B2B travel API (FastAPI), vulnerable/fixed deploys, traffic generator
specs/       invariants.md: the team-authored property checks
seeds/       defender-only ground truth (git-ignored)
demo/        make demo runner, config, recorded LLM responses
bench/       scorer that compares tickets with the ground truth
tests/       unit tests, live end-to-end tests, and the build-failing guards
docs/        ARCHITECTURE, SAFETY, BENCHMARKS, DEMO_SCRIPT, KNOWLEDGE_GRAPH, API_INVENTORY,
             ROUND2_ARCHITECTURE, IDENTITY_THREAT_MODEL, ACCEPTANCE_MATRIX, ROUND2_BASELINE_AUDIT
```

## Ownership

Each member owns, and can explain end to end, their modules. See `docs/ARCHITECTURE.md`.
