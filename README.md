# Preflight

**VoyageHack 4.0 · Fraud Prevention & Security: Agentic Real-Time DAST**

[![ci](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml/badge.svg)](https://github.com/hazelmayank/preflight-dast/actions/workflows/ci.yml)

**Preflight is a security agent for travel platforms. It notices every deploy, learns the API without any
documentation, and proves which business rules the new version breaks.** Then it files a ticket for the right team
and tests the fix by itself.

**Live demo: <https://preflight-demo.onrender.com>** (a read-only copy of a finished run; the first load can take
up to a minute while the free server wakes up)

> **AI suggests. Code decides. Humans approve anything risky.**

![The control room while the agent retests v1.1.0: a person is asked to approve, and the three answers on top say that v1.1.0 cannot ship yet](docs/images/live-map.png)

*The control room during a real demo run. The boxes with a blue border are working at that moment. On top, a person
is asked for permission before any payment or refund is sent.*

## The problem

On a travel platform the worst flaws do not look like attacks. Every request is valid, only a business rule is broken:

- a refund pays back more than the customer paid;
- one agency reads another agency's bookings;
- a copied session is enough to take over an account.

A normal scanner looks for known bad patterns, so it misses these. A manual test finds them, but not after every deploy.

## Results

Measured on 27 December 2026, commit `f270162`: three demo runs from a fresh clone, all passed. Times are the median.

| | Our own test app |
|---|---|
| Planted issues found | **27 of 28** |
| False positives on the fixed version | **0** |
| Requests outside the allowed scope | **0** |
| From a deploy to the first proof | **4.9 s** |
| Whole demo, four deploys | **100.6 s** |
| Tickets closed by the automatic retest | **37 of 39** (the other two are bugs that `v1.3.0` brings in) |

We planted those issues ourselves, so this is a regression score, not a blind test. On
[VAmPI](https://github.com/erev0s/VAmPI), a public app we did not write, the whole loop ran and the first run found
**3 of its 9** listed flaws. We publish the misses too: [docs/EXTERNAL_RUNS.md](docs/EXTERNAL_RUNS.md).

## Try it

You need Python 3.11 or newer. No API key and no internet connection are needed after the install.

```bash
git clone https://github.com/hazelmayank/preflight-dast.git
cd preflight-dast
pip install -r requirements.txt
python -m demo.run_demo --keep-alive
```

Open <http://127.0.0.1:8001> while it runs. After about 100 seconds the terminal prints a scoreboard and
`DEMO PASSED`; the control room stays open until you press Ctrl-C. On Windows, run it inside WSL's own file system:
from `/mnt/c` it is much slower.

| To do this | Run |
|---|---|
| Approve every risky step yourself, in the browser | `python -m demo.run_demo --keep-alive --manual` |
| Run with no AI at all, only the team's rules | `python -m demo.run_demo --llm none` |
| Run with a live model | set `GROQ_API_KEY` or `ANTHROPIC_API_KEY`, then `--llm groq` or `--llm anthropic` |
| Run all tests (1,400+) | `python -m pytest` |
| Score the last run | `python -m bench.score` |
| Use Docker | `docker compose up --build` |
| Host a read-only copy of a finished run | connect the repository on [Render](https://render.com) as a Blueprint ([render.yaml](render.yaml)) |

With `make`, the same things are `make demo-live`, `make demo-live MANUAL=1`, `make test`, `make bench` and `make up`.

## How it works

```mermaid
flowchart TB
    subgraph A["1 · Notice the deploy and learn the app"]
        direction LR
        T["Change watcher<br/>webhook, version, JS bundle, logs"] --> R["Recon<br/>front end, HAR, logs, no spec"]
        R --> I["Inventory<br/>active, zombie, shadow"]
        R --> KG["Knowledge graph<br/>roles, tenants, workflows"]
    end
    subgraph B["2 · Decide what to test"]
        direction LR
        P["Proposer<br/>team rules, optional AI"] --> V["Validation<br/>35 known rules only"]
        V --> H["Human<br/>confirms the rules"]
        H --> PL["Planner<br/>code, one plan per rule"]
    end
    subgraph C["3 · Test through one safety gateway"]
        direction LR
        g1["Scope<br/>allowed targets only"] --> g2["Rate limit<br/>slows down, backs off"]
        g2 --> g3["Approval<br/>and kill switch"]
        g3 --> g4["Audit log<br/>hash-chained"]
    end
    subgraph D["4 · Prove, report, retest"]
        direction LR
        VF["Verifier<br/>normal flow + 2 violations"] --> TR["Triage<br/>cause, severity, owner"]
        TR --> RP["Ticket<br/>evidence, impact, fix"]
        RP --> RT["Retest<br/>on the next deploy"]
    end
    A --> B --> C --> D

    classDef ai fill:#fff4d6,stroke:#c98a00,color:#1f2328;
    classDef person fill:#ffe8e0,stroke:#c4532d,color:#1f2328;
    classDef code fill:#e6f0ff,stroke:#2d5fa8,color:#1f2328;
    classDef gate fill:#e7f7ea,stroke:#1f7a3a,color:#1f2328;
    class P ai;
    class H person;
    class T,R,I,KG,V,PL,VF,TR,RP,RT code;
    class g1,g2,g3,g4 gate;
```

1. **Notice and learn.** A signed CI/CD webhook, a new version, a changed front-end bundle or a new route in the logs
   wakes the agent. It maps the API from the front end, recorded traffic and logs.
2. **Decide what to test.** The team's rules, and a language model if you switch one on, suggest which business rule
   fits which endpoint. Only our 35 known rules on known endpoints pass. A person confirms them.
3. **Test safely.** Every request goes through one gateway: allowed targets, rate limit, approval, kill switch, audit log.
4. **Prove, report, retest.** Code alone decides what is a finding. The next deploy runs the same proof again.

### One rule, from deploy to fix

The rule: a refund is never more than the amount paid.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant H as Human
    participant G as Safety gateway
    participant T as Travel app
    Note over T: v1.0.0 is deployed
    A->>H: May I test: refund <= amount paid?
    H->>A: yes
    A->>G: normal flow: book, pay, cancel, refund
    G->>H: risky, needs approval
    H->>G: approved by name
    G->>T: works as it should
    A->>G: one change: refund twice the amount
    G->>T: accepted = violation 1
    A->>G: again, on a fresh booking
    G->>T: accepted = violation 2
    A->>H: ticket: evidence, impact, owner, fix
    Note over T: v1.1.0: the fix
    A->>G: run the stored proof again
    G->>T: refused, normal refund works
    A->>H: ticket Resolved
```

### What counts as a finding

| What happened | Result |
|---|---|
| The normal request did not work | inconclusive, not reported |
| The normal request worked, the changed one was refused | clean |
| The changed request broke the rule once, but not a second time on fresh data | inconclusive, not reported |
| The app answered with a server error or a rate limit | inconclusive, never read as clean |
| The normal request worked and the rule was broken **twice** | **finding**, one ticket per root cause |

A high or critical finding also waits for a named person before it becomes a ticket.

## The control room

### Account takeover, step by step

![Five steps of an account takeover that worked on v1.0.0. On v1.1.0 the chain stops at step 2](docs/images/account-takeover.png)

With a copied session of a test user, the agent changes the e-mail, resets the password and signs in as that user. Each
step has its own request as proof. After the fix the same chain is blocked at step 2. How a session gets stolen is not
tested: the agent hands over a session of its own test user, and the screen says so.

### A ticket with its evidence

![A refund ticket with owner, impact, suggested fix, the normal request and two violations](docs/images/ticket.png)

The ticket names the owner, the impact in money, the fix, the normal request that worked and the two that broke the rule.
A `repro.sh` file rebuilds the case. Files for Jira, Slack and Teams are written to `out/exports/`; nothing is sent.

### Retest after every deploy

![Tickets marked Resolved after the fix, and one marked Reopened](docs/images/retest.png)

Fixed bugs close by themselves. The first one came back in `v1.3.0`, so its ticket was reopened.

### Coverage of the eight attack classes

![Table of the eight classes with checks run, issues found and what is not tested](docs/images/coverage.png)

The classes come from the problem statement. The last column says what we do **not** test.

### Forgotten APIs

![Two zombie endpoints with owner, last traffic and a recommendation](docs/images/inventory-zombie.png)

The inventory labels each endpoint active, new, shadow or zombie, with its owner, its last real traffic and what to do.

### Safety

![Safety status: valid audit chain, kill switch clear, rate, refused requests and flagged hosts](docs/images/safety.png)

## What the demo shows

The demo starts a synthetic travel app and ships four versions of it. A scripted person called `demo-operator` gives the
approvals, and the screen says that it is a script. It lives in `demo/`, outside the agent.

| Version | What is in it | What the agent does |
|---|---|---|
| `v1.0.0` | many planted bugs | maps 39 endpoints with no spec, proves the bugs, files tickets |
| `v1.1.0` | every planted bug fixed | retests and closes the tickets, then checks everything again: no false positive |
| `v1.2.0` | two new endpoints, each with a bug; a new host | catches both; lists the new host for a person and does not test it |
| `v1.3.0` | a refactor brings the refund bug back and adds a race | reopens the old ticket and files a new one |

It also sends one forged webhook and one request outside the scope, to show that both are refused. The results are in
`out/`: tickets, the audit log, `inventory.md` and an `openapi.json` made from traffic.

### Orchestrator states

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> DETECTING: new version, bundle, webhook or route
    DETECTING --> MAPPING: deploy event stored
    MAPPING --> PROPOSING: API map and what changed
    PROPOSING --> AWAITING_CONFIRM: something new to decide
    PROPOSING --> PLANNING: nothing new to decide
    AWAITING_CONFIRM --> PLANNING: a person confirmed
    AWAITING_CONFIRM --> STOPPED: no answer in time
    PLANNING --> CHECKING: changed endpoints first
    CHECKING --> REPORTING: finding
    REPORTING --> CHECKING
    CHECKING --> RETESTING: open tickets, then a full sweep
    RETESTING --> MONITORING: Resolved or Reopened
    MONITORING --> DETECTING: next change
    MONITORING --> STOPPED: stopped by a person
    CHECKING --> PAUSED_SAFETY: kill switch
    PAUSED_SAFETY --> DETECTING: a named person releases it
    PAUSED_SAFETY --> STOPPED: policy file changed or audit damaged
    STOPPED --> [*]
```

If the agent is stopped in the middle, a restart with the same `out/` folder goes on from there.

## The 35 rules

| Class | Rules | Examples |
|---|---|---|
| Access control | 5 | another agency's booking, admin pages, a role change by a normal user |
| Business logic | 11 | refund limits, double refund, client-set price, coupon reuse, refund race |
| Authentication and sessions | 9 | account takeover, password reset, e-mail change, logout, login guessing |
| Injection | 2 | SQL, template |
| API hygiene | 3 | internals in errors, open redirect, login rate limit |
| Data exposure | 1 | fields a role should not see |
| Server-side risks | 3 | server-side requests, file access, unsigned webhooks |
| Zombie and shadow APIs | 1 | an old version that skips today's checks |

Each rule is one normal request plus **one** controlled change. They are property checks, not a list of attack payloads.
All of them: [specs/invariants.md](specs/invariants.md).

## Safety

| Rule | How it is enforced |
|---|---|
| One way out | `preflight/safety/gateway.py` is the only code that opens a connection; `tests/test_egress_guard.py` fails the build otherwise |
| Local targets only | a hard limit in code (`ceiling.py`); `scope.yaml` can only make it narrower |
| No overload | token bucket, and it slows down when the app gets slow or returns errors |
| A person approves risky actions | pay, cancel, refund, payout and role change are held; an approval is tied to the request, expires and names the person |
| The agent cannot approve itself | `tests/test_no_auto_approve.py` fails the build if agent code approves anything |
| Kill switch | checked before every request and during every wait |
| Audit log | each entry holds the hash of the one before it, so an edit is detected; secrets are masked |
| A model has no power | it only names a rule from our list; it sees endpoint and field names, never values; by default it cannot be reached at all |
| No access to the answers | `tests/test_seed_isolation.py` fails the build if the agent reads the list of planted bugs |

Details: [docs/SAFETY.md](docs/SAFETY.md).

## Limits, stated openly

- **Not a blind test.** The test app and its bugs were written by the team that built the agent.
- **Lower coverage on other apps.** 3 of 9 on VAmPI. A new app needs a config file and a recording of normal use.
- **The default demo replays an AI answer, it does not call a model.** The recording is the unedited answer of
  `openai/gpt-oss-120b` through Groq on 27 December 2026, mistakes included. The screen and the log call it a replay.
- **The model added no finding of its own.** On our app 24 of its 30 first suggestions matched our rules and 3 were
  refused by validation. The checks that only the model suggested, there and on VAmPI, ended inconclusive.
- **No check** for NoSQL, command or header injection, or CSRF. Reset-token expiry (`S26`) has a check that cannot be
  proven in one run; it is the one planted issue we miss.
- **No browser inside the agent.** It reads the front-end code, recorded traffic and logs.
- **Synthetic data only.** Logs, DNS records and amounts are made up. They are not TBO data.

## Read more

| Document | What is in it |
|---|---|
| [PS_COVERAGE](docs/PS_COVERAGE.md) | the problem statement line by line, with code, test and screen |
| [BENCHMARKS](docs/BENCHMARKS.md) | every check, every miss and the timings |
| [EXTERNAL_RUNS](docs/EXTERNAL_RUNS.md) | VAmPI, the real model and OWASP ZAP |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | modules, data flow and who owns what |
| [SAFETY](docs/SAFETY.md) | the safety design and what it does not protect against |
| [IDENTITY_THREAT_MODEL](docs/IDENTITY_THREAT_MODEL.md) | account takeover in detail |
| [KNOWLEDGE_GRAPH](docs/KNOWLEDGE_GRAPH.md), [INVENTORY](docs/INVENTORY.md) | how the agent learns the app |
| [DEMO_SCRIPT](docs/DEMO_SCRIPT.md) | a guided tour of the demo |

```
preflight/   the agent: safety, recon, inventory, knowledge, discovery, llm, planning, execution,
             triage, reporting, orchestrator, ui
target/      the synthetic travel API and its traffic generator
demo/        the demo runner and the recorded model answers
bench/       the scorer, the benchmark and the VAmPI run
specs/       the 35 rules in words
tests/       unit tests, end-to-end tests and the guards that fail the build
```

Team WeBallinCode · VoyageHack 4.0
