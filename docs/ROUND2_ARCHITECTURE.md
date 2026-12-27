# Round 2 architecture

**Status: the design of 2026-12-15. For what is built today, see the first table of [ACCEPTANCE_MATRIX.md](ACCEPTANCE_MATRIX.md).** Written 2026-12-15 against commit `0e37b46` and the
[baseline audit](ROUND2_BASELINE_AUDIT.md). On `main` since then: gateway hardening (`df62f75`), synthetic
identity flows in the target (`ae7d856`), knowledge graph (`dea8a74`), shadow and zombie API inventory
(`c43e547`) and the identity and session checks, INV-09 to INV-11 and INV-26 to INV-30 (`a585d37`). Where
the built code differs from the module plans below, the code is the reference. Not built yet: live LLM as
the default, blind-planted bugs and the Identity Continuity Graph.
Companion documents: [acceptance matrix](ACCEPTANCE_MATRIX.md), [identity threat model](IDENTITY_THREAT_MODEL.md).

## Contents

1. [Summary](#1-summary)
2. [What stays the same](#2-what-stays-the-same)
3. [Findings that shaped the design](#3-findings-that-shaped-the-design)
4. [Safety decisions](#4-safety-decisions)
5. [System overview](#5-system-overview)
6. [Foundations to fix first](#6-foundations-to-fix-first)
7. [Module designs](#7-module-designs) (M1 to M18)
8. [Changes to the synthetic target](#8-changes-to-the-synthetic-target)
9. [Files written at run time](#9-files-written-at-run-time)
10. [Build order and cut line](#10-build-order-and-cut-line)
11. [Risks](#11-risks)
12. [Decisions to approve](#12-decisions-to-approve)

## 1. Summary

Round 2 adds account takeover testing to the existing loop. The pipeline, the gateway and the eight invariants stay.
The main additions are:

- **Three identity invariants** that cover four topics: password reset, email change, session revocation and stolen
  cookie replay.
- **An Identity Continuity Graph** that records which persona obtained which credential, and how. It explains *why*
  an access was illegitimate, not only that it succeeded.
- **A stateful engine** that runs each takeover as a fixed script on disposable synthetic accounts and stops at a
  read-only proof.
- **A continuous deploy loop** that discovers, compares, tests and retests for as many deploys as arrive.
- **A live LLM** that can only pick from a closed list, with a labelled rule-based fallback.

The core principle is unchanged: **AI suggests. Deterministic code decides. Humans approve risky execution.**

Tags used below: **[keep]** exists and is not changed, **[change]** exists and is edited, **[new]** does not exist yet.

## 2. What stays the same

| Part | Commitment |
|---|---|
| INV-01 to INV-08 | Same ids, kinds and meaning. Their checks stay in `preflight/execution/checks.py`. INV-06 and INV-08 become more accurate |
| State machine | Same states and order. Two are added: `DIFFING` and `ERROR` |
| `Gateway.send` | Still the only network exit. New arguments are optional |
| Verifier rule | Still a passing control plus two reproductions. It becomes stricter, never looser |
| Guard tests | `test_egress_guard.py`, `test_seed_isolation.py` and `test_no_auto_approve.py` stay and gain cases |
| `python -m demo.run_demo` | Still works offline, with no Docker and no API key |
| Ticket ids | `FIND-INV-01` style ids stay for the first finding of each invariant |

## 3. Findings that shaped the design

The audit lists the known defects. While preparing this design I tested the gateway and verifier against throwaway local
servers and mocks. I found **six problems that the audit does not list**. No repo file was changed.

| # | Problem | Evidence | Why it matters now | Fixed in |
|---|---|---|---|---|
| N1 | **The gateway shares one cookie jar between all callers.** A cookie set for one account is sent on the next anonymous request | Ran it: a request with no headers carried `sid=VICTIM` | As soon as the target uses cookies, an "attacker" request could silently use the victim's session. Every takeover result would be unreliable | M9 |
| N2 | **An encoded path skips approval.** `POST /bookings/B1/%70ay` was sent and reached the pay route with no approval | Ran it: HTTP 200, while `/pay` was held | Approval rules match the raw path, but the server decodes it | M9 |
| N3 | **The gateway allows deploys.** `POST /_deploy` is in scope and not reserved | Ran it: HTTP 200 | INV-08 already receives the deploy token on the vulnerable build. The agent must never be able to change the build | M9 |
| N4 | **An approval does not record who is calling.** Two callers with different tokens got the same approval id | Ran it | "Revoke all sessions" has the same URL and body for victim and attacker | M10 |
| N5 | **HTTP 429 and 5xx count as *clean*.** If the variation is rate limited or crashes, the verifier says the invariant held | Ran `verify()` with 429, 500 and 503: all *clean* | Login and reset routes are often rate limited, so this would hide real findings | M11 |
| N6 | **The human is shown text written by the model.** `statement` comes from the LLM and is not compared with the catalogue | Read `invariant_schema.py:53` and `machine.py:158` | A wrong or manipulated statement could mislead the person who confirms it | M7 |

N1 was checked further: giving the client a cookie jar that rejects all domains stops the carry-over, and an explicit
`Cookie` header still works.

## 4. Safety decisions

These are fixed. Later sections may not weaken them.

### 4.1 No automatic approval

| Decision | Enforced by |
|---|---|
| Only a named human can approve, confirm or release. Agent code cannot call those functions | `test_no_auto_approve.py` **[change]**: covers the new human-only functions |
| One approval covers one exact request: method, canonical URL, params, body and caller. It works once and expires after 15 minutes | Fingerprint v2 and an atomic `claim` (M10) |
| No "approve the whole scenario" option, even though it would save clicks | By design. See decision D2 |
| Human decisions are written to a separate store. In Docker the agent can only read it | Read-only volume (M17) |
| Confirming an invariant does not approve any request | Separate records, as today |
| `demo-operator` stays in `demo/` and is announced on screen | Same guard tests, plus a UI label |

### 4.2 No external target traffic

| Decision | Enforced by |
|---|---|
| `allowed_hosts` stays `127.0.0.1` and `localhost`, also in Docker | `scope.yaml` **[keep]**, checked by hash at run time |
| Identity requests may only name synthetic accounts | Subject guard in the gateway: addresses must match an allowlist that ends in `.test` (M9) |
| No real email is ever sent. Reset messages go to a synthetic inbox inside the target | The target has no mail code |
| The Compose network has no route to the internet | `internal: true` (M17) |
| A live LLM call is the only permitted outside traffic. It is off by default and uses its own channel | `scope.live.yaml`, whose target section must equal `scope.yaml` (M7) |

### 4.3 No destructive wallet actions

| Decision | Enforced by |
|---|---|
| The target offers only `GET /api/v1/wallet`. No route can change a wallet | Target test |
| The gateway refuses any write to wallet, withdrawal, payout, transfer or beneficiary paths. **A human approval cannot override this** | `forbidden` rules, checked before approval (M9) |
| A takeover stops at a read-only proof. A hijacked session may send GET requests only, apart from the scripted steps | Engine session rule (M3) and the gateway's `read_only` argument (M9) |
| Scenarios never pay, refund, cancel or book with a hijacked session | Scenario validator (M3) |
| Account and user deletion, and `/_deploy`, are also forbidden | `forbidden` rules |

The existing pay, cancel and refund checks stay. They act only on bookings the agent created for the test, and each
request still needs a human approval.

### 4.4 No hidden seed access

| Decision | Enforced by |
|---|---|
| Nothing in `preflight/` reads `seeds/`, `target/` or `bench/` | `test_seed_isolation.py` **[change]**: adds `blind` paths |
| The agent's Docker image does not contain those folders | Image content test (M17) |
| Blind issues are planted by someone who does not work on the agent. Developers and AI assistants do not open the list | Sealed manifest with a hash published first (M16) |
| The synthetic inbox is used as a mailbox, not a back door. The attacker persona has no key for the victim's inbox | Per-mailbox keys, checked by the target and the graph |

### 4.5 Evidence and secrets

| Decision | Enforced by |
|---|---|
| Every stored or displayed value goes through one redactor | `safety/redaction.py` (F1) |
| Any secret the agent learns is masked by exact value, wherever it later appears | In-memory secret registry (F1) |
| Passwords, cookies, reset tokens and inbox keys exist only in memory | Canary test over every file in `out/` |

## 5. System overview

```mermaid
flowchart TB
    subgraph see["Discover"]
        W["Watcher"] --> D["Discovery<br/>bundle, HAR, logs, safe probes (M4)"]
        D --> CL["Classifier<br/>active, shadow, zombie (M5)"]
        CL --> DF["Deploy diff and test order (M6)"]
    end
    subgraph propose["Propose"]
        DF --> AI["Live LLM, closed schema (M7)"]
        DF -. "if live fails" .-> FB["Rule-based fallback (M8)"]
        AI --> V{{"Validation against catalogue and map"}}
        FB --> V
        V --> H{{"Human confirms (M10)"}}
    end
    subgraph prove["Prove"]
        H --> CK["INV-01 to INV-08"]
        H --> ID["INV-09 to INV-11 (M1)<br/>takeover engine (M3)"]
        ID <--> G["Identity Continuity Graph (M2)"]
        CK --> VF["Verifier and evidence check (M11)"]
        ID --> VF
    end
    subgraph act["Act"]
        VF --> BR["Blast radius (M13)"]
        BR --> T["Ticket (M12) and patch advice (M14)"]
        T --> RT["Retest after the next deploy (M15)"]
        RT -.-> W
    end
    GW["Safety gateway (M9): the only network exit"]
    see --> GW
    prove --> GW
    RT --> GW
    UI["Control room (M18)"] --- H

    classDef llm fill:#fff4d6,stroke:#c98a00,color:#222,stroke-dasharray: 5 3;
    classDef gate fill:#e7f7ea,stroke:#1f7a3a,color:#222,stroke-width:2px;
    class AI llm;
    class GW,H gate;
```

Only the dashed yellow box uses a model. It produces proposals and nothing else.

### States

```
IDLE -> DETECTING -> MAPPING -> DIFFING -> PROPOSING -> AWAITING_CONFIRM -> PLANNING -> CHECKING
     -> REPORTING -> MONITORING -> (next deploy) DETECTING -> MAPPING -> DIFFING -> RETESTING -> ... -> DONE
```

`PAUSED_SAFETY` can be entered from any state, as today. `ERROR` is new: a failed run ends there with a visible reason
instead of crashing and leaving an old state on screen.

### Shared types

Other modules refer to these additions. All new fields have defaults, so existing code keeps working.

```python
# preflight/execution/client.py [change]
@dataclass
class Exchange:
    ...                                  # existing fields
    request_id: str = ""                 # gateway id, links evidence to the audit log
    principal: str = ""                  # persona or account label that sent it
    set_cookies: list[str] = field(default_factory=list, repr=False)   # memory only

# preflight/execution/oracle.py [change]
@dataclass(frozen=True)
class Trial:
    number: int = 1                      # 1 or 2
    variation: str = "default"

# CheckContext gains one field: trial: Trial = Trial()

@dataclass
class CheckResult:
    ...                                  # existing fields
    variation: str = "default"
    takeover: bool = False               # identity checks only
    breaks: list[ContinuityBreak] = field(default_factory=list)
```

## 6. Foundations to fix first

These come from the audit's P0 and P1 lists. The identity work depends on them.

| # | Fix | Files | Tests | Done when |
|---|---|---|---|---|
| F1 | One redactor, driven by `sensitive_fields.yaml` plus a registry of known secret values. It covers keys, URLs, path segments and PII | `preflight/safety/redaction.py` **[new]**, `preflight/safety/audit.py` **[change]**, `preflight/execution/client.py` **[change]** | `tests/test_redaction.py` **[new]** | Planted canary values appear in no file under `out/` |
| F2 | Survive outages: bounded retries while polling, and the `ERROR` state | `preflight/orchestrator/machine.py`, `preflight/orchestrator/watcher.py` **[change]** | `tests/test_resilience.py` **[new]** | The target restarts mid-run and the run continues |
| F3 | INV-06 skips one step at a time. INV-08 files one finding per endpoint | `preflight/execution/checks.py` **[change]** | `tests/test_checks.py` **[change]** | A refund without a cancel is found. Each ticket's endpoint, owner and curl agree |
| F4 | Several endpoints per invariant. The first keeps the plain id; others get a suffix such as `INV-02#4c1e` | `preflight/discovery/invariants.py`, `preflight/discovery/rulebook.py`, `preflight/planning/planner.py` **[change]** | `tests/test_invariant_proposals.py` **[change]** | Two endpoints under INV-02 get separate confirmations and tickets |
| F5 | Plans are bound to the confirmed parameters by digest | `preflight/planning/planner.py` **[change]** | `tests/test_invariant_proposals.py` **[change]** | A plan with an unconfirmed endpoint is rejected |

One existing test must change: `test_audit.py::test_redaction` asserts that a passport number is **kept**. F1 masks it.
This makes the safety test stricter, not weaker.

## 7. Module designs

Every network call in every module goes through `ApiClient.call` and then `Gateway.send`. This is not repeated under each
module. "Agent code" means everything in `preflight/` except `preflight/ui/`.

### M1. Three identity invariants

| Id | Kind | Rule shown to the human |
|---|---|---|
| INV-09 | `recovery_binding` | A password reset works only with an unused proof that was issued to that same account |
| INV-10 | `identity_change_proof` | An account's email changes only after fresh proof by its owner and confirmation from the new address |
| INV-11 | `session_revocation` | Logout, password change and password reset end every session they should, including copied cookies |

| Id | Normal flow (control) | Variations, one at a time | Safe result |
|---|---|---|---|
| INV-09 | The victim requests a reset, reads their own inbox, sets a new password and logs in | `swapped_account`: the attacker's own token is used for the victim's account. `reused_token`: a used token is sent again | Refused, and the victim's password is unchanged |
| INV-10 | The victim gives their current password, confirms from the new inbox, and the email changes | `no_fresh_proof`: only a copied session, no password. `unconfirmed_change`: the confirmation step is skipped | Refused, and `GET /me` still shows the old email |
| INV-11 | Two sessions work before the event. A new login works after it | `after_logout`, `after_password_change`, `after_reset`: a cookie copied earlier is replayed from another client | 401 for the copied cookie |

A copied cookie that works *before* revocation is normal behaviour and is never reported.

- **Responsibilities:** define the three kinds, their variations and the checks. Turn an engine result into a
  `CheckResult`. State exactly which variations ran, so that *clean* is never broader than the test.
- **Inputs:** confirmed `CheckPlan`, `CheckContext`, `Trial`.
- **Outputs:** `CheckResult` with variation, evidence, graph breaks and a takeover flag.
- **Files:** `preflight/discovery/invariant_schema.py` **[change]**, `preflight/execution/identity_checks.py` **[new]**,
  `preflight/execution/checks.py` **[change]** (registry only), `specs/invariants.md` **[change]**.

```python
# invariant_schema.py: three entries are added to CATALOGUE and ALLOWED_PARAMS
VARIATIONS: dict[str, tuple[str, ...]] = {          # kinds not listed have one: ("default",)
    "valid_transitions": ("skip_all", "skip_pay", "skip_cancel"),
    "recovery_binding": ("swapped_account", "reused_token"),
    "identity_change_proof": ("no_fresh_proof", "unconfirmed_change"),
    "session_revocation": ("after_logout", "after_password_change", "after_reset"),
}

# identity_checks.py: same signature as the eight existing checks
def inv09_recovery_binding(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult: ...
def inv10_identity_change(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult: ...
def inv11_session_revocation(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult: ...
```

- **Error conditions:** a missing endpoint role, no free victim, a denied approval, or a 429 or 5xx answer raises
  `Inconclusive` with a reason. None of these becomes *clean*.
- **Security boundaries:** synthetic accounts only. Cookie theft is simulated by the test; how a real cookie would be
  stolen is not tested, and the ticket says so.
- **Unit tests:** `tests/test_identity_checks.py` **[new]**: each variation against a fake client, and the refusal and
  error mapping.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: all seven variations on the vulnerable and fixed builds.
- **Acceptance:** every variation reports a finding on the vulnerable build and is clean on the fixed build. The eight
  existing checks keep their verdicts, apart from the INV-06 and INV-08 corrections in F3.

### M2. Identity Continuity Graph

The graph answers one question: *can this access be traced back to a proof by the account's owner?*

- **Responsibilities:** record personas, accounts, mailboxes, credentials and sessions, and how each led to the next.
  Evaluate five fixed rules. Export a version without secrets for tickets and the UI.
- **Inputs:** typed events from the engine, each linked to a gateway request id.
- **Outputs:** a list of `ContinuityBreak`, and a public JSON view.
- **Files:** `preflight/identity/graph.py` **[new]**.

| Rule | Breaks when | Used by |
|---|---|---|
| C1 Ownership | A persona holds a working session on an account it never proved control of | All takeover proofs |
| C2 Binding | A credential issued for account A changes or opens account B | INV-09 |
| C3 Single use | A used credential is accepted again | INV-09 |
| C4 Revocation | A session works after an event that should have ended it | INV-11 |
| C5 Fresh proof | An email changes without a new proof after the session was opened | INV-10 |

```python
class NodeKind(StrEnum):
    PERSONA = "persona"; ACCOUNT = "account"; MAILBOX = "mailbox"
    CREDENTIAL = "credential"; SESSION = "session"

class EdgeKind(StrEnum):
    OWNS = "owns"; ISSUED_FOR = "issued_for"; DELIVERED_TO = "delivered_to"; PROVED = "proved"
    OPENED = "opened"; COPIED_TO = "copied_to"; USED_ON = "used_on"; CHANGED = "changed"; REVOKED = "revoked"

@dataclass(frozen=True)
class Event:
    seq: int
    kind: EdgeKind
    src: str            # alias such as "attacker" or "reset-token#2", never a real value
    dst: str
    request_id: str

@dataclass(frozen=True)
class ContinuityBreak:
    rule: Literal["C1", "C2", "C3", "C4", "C5"]
    explanation: str
    path: tuple[str, ...]          # aliases, in order
    request_ids: tuple[str, ...]

class IdentityGraph:
    def add(self, kind: EdgeKind, src: str, dst: str, request_id: str) -> Event: ...
    def breaks(self) -> list[ContinuityBreak]: ...
    def owner_path(self, session: str) -> tuple[str, ...] | None: ...   # None: no legitimate path
    def to_public_dict(self) -> dict[str, Any]: ...
```

- **Error conditions:** an unknown node, an event out of order or a missing request id raises `GraphError`. The check
  becomes inconclusive.
- **Security boundaries:** no network access, no file access and no model input. It stores aliases only, never values or
  hashes of values.
- **Decision rule:** a violation needs **both** the observed HTTP behaviour and the matching graph break. If they
  disagree, the result is inconclusive. The graph can therefore prevent a finding but never create one alone.
- **Unit tests:** `tests/test_identity_graph.py` **[new]**: one broken and one legitimate history per rule, event order,
  and no secret values in the export.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: the exported path matches the audit log's request ids.
- **Acceptance:** all five rules are detected, a legitimate reset and email change give no breaks, and the export
  contains no canary value.

### M3. Stateful takeover engine

- **Responsibilities:** run a fixed script step by step, keep the victim's and attacker's sessions apart, stop at the
  first refusal, and prove impact with read-only requests.
- **Inputs:** `Scenario`, `IdentityBinding` (which endpoint plays which role), `VictimPool`, `Trial`.
- **Outputs:** `AtoTrial` with evidence, graph breaks and the point where it stopped.
- **Files:** `preflight/identity/engine.py`, `scenarios.py`, `session.py`, `bindings.py`, `identity.yaml` **[all new]**.

```
LEASE victim -> BASELINE -> ARRANGE -> ATTACK -> PROVE -> IMPACT -> CLOSE
                   |           |          |         |
             control failed  setup     refused   not the victim
             INCONCLUSIVE    failed    SAFE      NOT PROVEN
```

| Scenario | Starting point | Path to takeover |
|---|---|---|
| ATO-A (INV-09) | Attacker has only their own account | Reset own password, use that token on the victim's account, log in as the victim |
| ATO-B (INV-10) | Attacker has a copied cookie | Change the email without a password, request a reset, read it in the attacker's inbox, log in |
| ATO-C (INV-11) | Attacker has a copied cookie | The victim logs out or resets, and the attacker is still in |

A takeover is **proven** only when the attacker's own session returns the victim's user id from `GET /me`, in both
trials. Otherwise the ticket reports the broken rule and says "takeover not proven".

```python
class Phase(StrEnum):
    LEASE = "lease"; BASELINE = "baseline"; ARRANGE = "arrange"; ATTACK = "attack"
    PROVE = "prove"; IMPACT = "impact"; CLOSE = "close"

@dataclass(frozen=True)
class Step:
    phase: Phase
    persona: Literal["victim", "attacker"]
    action: Literal["login", "request_reset", "read_inbox", "confirm_reset", "request_email_change",
                    "confirm_email_change", "change_password", "logout", "copy_cookie", "whoami", "read_impact"]

@dataclass(frozen=True)
class Scenario:
    id: str                      # "ATO-A"
    invariant_id: str
    variation: str
    precondition: str            # shown in the ticket
    steps: tuple[Step, ...]

@dataclass
class SessionHandle:             # one per persona; cookies are never shared
    alias: str
    account: str
    cookie: str = field(repr=False)
    hijacked: bool = False       # True: GET only, apart from scripted steps

@dataclass
class AtoTrial:
    scenario_id: str
    variation: str
    victim: str                  # alias
    baseline_ok: bool
    violated: bool
    takeover: bool
    breaks: list[ContinuityBreak]
    exchanges: list[Exchange]
    stopped_at: Phase
    reason: str

class VictimPool:
    def lease(self) -> Account: ...            # raises PoolExhausted
class AtoEngine:
    def run(self, scenario: Scenario, trial: Trial) -> AtoTrial: ...
```

- **Error conditions:** `PoolExhausted`, `BindingError`, approval denied, 429 or 5xx, transport error: all inconclusive.
  400, 401, 403, 404, 409, 410 and 422 count as a refusal, but only after a passing baseline that used the same endpoint.
- **Security boundaries:**
  - Each trial leases a **new** victim that owns no bookings. Victims are never reused, so trial 2 is independent.
  - The attacker persona has no key for the victim's inbox. A step that tries to read it raises an error.
  - A scenario is rejected when loaded if it contains an action outside the list above.
  - Scenarios are code reviewed by humans. The LLM cannot write or reorder steps.
- **Unit tests:** `tests/test_ato_engine.py` **[new]**: every stop condition, cookie separation, pool exhaustion, inbox
  separation, and refusal of writes from a hijacked session.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: the three scenarios prove a takeover on the vulnerable
  build and stop at the attack step on the fixed build.
- **Acceptance:** each scenario reaches a proven takeover twice, with two different victims. No request other than a
  scripted step or a GET is sent with a hijacked session.

### M4. Runtime API discovery

- **Responsibilities:** find endpoints without a specification. Keep the three current sources and add new log lines
  while running, all scripts linked from a page, sibling versions, and a short list of common hidden paths.
- **Inputs:** target base URL, HAR, log files, `probes.yaml`.
- **Outputs:** `ApiMap` with evidence for each endpoint, and a probe report.
- **Files:** `preflight/recon/prober.py`, `preflight/recon/probes.yaml` **[new]**; `preflight/recon/js_parser.py`,
  `preflight/recon/logs.py`, `preflight/recon/har_parser.py`, `preflight/orchestrator/pipeline.py` **[change]**.

```python
@dataclass(frozen=True)
class ProbeResult:
    method: Literal["GET", "HEAD", "OPTIONS"]
    path: str
    status: int
    allow: tuple[str, ...]               # from the Allow header
    exists: bool                         # differs from the target's usual "not found" answer
    needs_auth: bool | None
    request_id: str

@dataclass(frozen=True)
class ProbeBudget:
    max_requests: int = 60
    max_paths: int = 40

def probe(client: ApiClient, amap: ApiMap, cfg: ProbeConfig, budget: ProbeBudget) -> list[ProbeResult]: ...
def read_new_lines(path: Path, offset: int) -> tuple[list[LogRow], int]: ...
```

How it stays accurate and gentle:

- It first requests a random path to learn what "not found" looks like.
- A `405` with an `Allow` header proves that a POST route exists without calling it.
- For each `/api/v1/...` path it tries `v0` and `v2`.
- In the HAR, a step without credentials is no longer assigned to the previous login. Reset journeys need this.

- **Error conditions:** an unreadable log line is counted and skipped. A spent budget ends probing with a note. A missing
  source reduces coverage and is shown as such.
- **Security boundaries:** GET, HEAD and OPTIONS only. Forbidden paths are never probed. Text from logs and bundles is
  untrusted data and is never executed or used as an instruction.
- **Unit tests:** `tests/test_discovery_prober.py` **[new]**: methods, budget, soft 404, version guesses, partial lines.
- **Integration tests:** `tests/test_recon_coverage.py` **[change]**: all business routes found, including one that
  appears in no bundle, HAR or log.
- **Acceptance:** every business route of the target is mapped, no false endpoint is added, and no probe uses a method
  that changes state.

### M5. Shadow and zombie classification

- **Responsibilities:** label each endpoint from evidence, say why, and recommend an action.
- **Inputs:** `ApiMap`, log rows with timestamps, `ProbeResult`s, `inventory.yaml`.
- **Outputs:** one `EndpointEvidence` per endpoint.
- **Files:** `preflight/inventory/classifier.py` **[change]**, `preflight/inventory/evidence.py`,
  `preflight/inventory/inventory.yaml` **[new]**.

| Label | Rule, checked in this order |
|---|---|
| `noise` | Only 404 answers in the logs, and the probe finds nothing |
| `retired` | Seen in the logs, but the probe returns 404 or 410 |
| `zombie` | Answers today **and** is either silent for 30 days or has a newer version in use |
| `shadow` | Answers today, but is missing from the front end and the recorded journeys |
| `active` | In the front end or the recorded journeys |
| `unconfirmed` | Not enough evidence, for example when the probe was refused |

```python
@dataclass(frozen=True)
class EndpointEvidence:
    endpoint: str
    label: Literal["active", "shadow", "zombie", "retired", "noise", "unconfirmed"]
    reasons: tuple[str, ...]
    hits_recent: int
    hits_total: int
    last_seen: str | None
    live_status: int | None
    anonymous_access: bool | None
    fields_exposed: tuple[str, ...]       # names only
    current_version: str | None           # for example GET /api/v1/bookings/{booking_id}
    owner: dict[str, str]
    recommendation: str

def classify(amap: ApiMap, rows: list[LogRow], probes: list[ProbeResult],
             cfg: InventoryConfig) -> list[EndpointEvidence]: ...
```

Time windows use log timestamps, not file names. The reference time is the newest log line.

A label is not a vulnerability. If an old version answers without a login while the current one requires it, that is
tested as INV-02 with the variation `anonymous_read`, with the normal control and two reproductions.

- **Error conditions:** no logs, or a failed probe, gives `unconfirmed`, never `active`.
- **Security boundaries:** pure code over collected evidence. It stores field names, not values.
- **Unit tests:** `tests/test_classifier_evidence.py` **[new]**: one case per label, time window edges, 404 noise.
- **Integration tests:** `tests/test_recon_coverage.py` **[change]**: v0 route is zombie with anonymous access; debug and
  webhook routes are shadow; a scanner's 404 is noise.
- **Acceptance:** all labels on the target are correct, and every shadow and zombie row has evidence, an owner and a
  recommendation.

### M6. Deployment diff scanning

- **Responsibilities:** compare two deploys, decide what to test first, and repeat for every deploy.
- **Inputs:** previous and current `MapSnapshot`, open tickets, confirmed bindings.
- **Outputs:** `DeployDiff` and an ordered `TestSelection`.
- **Files:** `preflight/orchestrator/diff.py` **[new]**, `preflight/orchestrator/machine.py` **[change]**,
  `preflight/orchestrator/config.py` **[change]**.

```python
@dataclass(frozen=True)
class EndpointShape:
    key: str                              # "POST /api/v1/auth/reset/confirm"
    body_fields: frozenset[str]
    query_params: frozenset[str]
    needs_auth: bool | None
    label: str

@dataclass(frozen=True)
class MapSnapshot:
    version: str
    bundle: str
    endpoints: dict[str, EndpointShape]

@dataclass(frozen=True)
class DeployDiff:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[tuple[str, str], ...]   # (endpoint, what changed)

@dataclass(frozen=True)
class TestSelection:
    retest: tuple[str, ...]                # open tickets, always first
    new: tuple[str, ...]                   # need a proposal and a human confirmation
    changed: tuple[str, ...]
    rest: tuple[str, ...]

def diff(old: MapSnapshot | None, new: MapSnapshot) -> DeployDiff: ...
def select(diff: DeployDiff, tickets: list[dict], bindings: list[InvariantCandidate]) -> TestSelection: ...
```

**The diff sets the order. It never skips a check.** A server-side bug can appear with no visible change in the API, so
everything confirmed still runs on each deploy. An existing confirmation carries over only if its id, endpoint and
parameters are identical. New endpoints always need a human.

The run ends after `stop_after_deploys` (default 2, so the current demo is unchanged) or when the monitor times out.

- **Error conditions:** a missing or unreadable snapshot is treated as a first deploy. If the version changes again
  during a cycle, the remaining results are marked inconclusive and a new cycle starts.
- **Security boundaries:** snapshots hold shapes and field names only. The agent detects deploys and cannot start one.
- **Unit tests:** `tests/test_deploy_diff.py` **[new]**: added, removed, changed, order, and carry-over of confirmations.
- **Integration tests:** `tests/test_continuous_deploys_e2e.py` **[new]**: a third deploy adds a vulnerable endpoint.
- **Acceptance:** the new endpoint in the third deploy gets a human confirmation, a check and a ticket, without a restart.

### M7. Strict live LLM proposals

- **Responsibilities:** ask a live model which invariant fits which endpoint, and which endpoint plays which identity
  role. Accept only values from a closed list. Record source, model, tokens and latency.
- **Inputs:** a reduced API map without emails or example values, the catalogue, and the map diff.
- **Outputs:** validated `InvariantCandidate`s and an `LlmCall` record.
- **Files:** `preflight/discovery/llm_schema.py`, `preflight/llm/router.py`, `preflight/safety/scope.live.yaml` **[new]**;
  `preflight/llm/anthropic.py`, `preflight/llm/base.py`, `preflight/llm/llm.yaml`, `preflight/discovery/prompts.py`
  **[change]**; `demo/record_live.py` **[new]**, which saves a live run as a replay fixture.

```python
class RoleBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["related", "tenant_param_source", "reset_request", "reset_confirm", "email_change",
                  "email_confirm", "password_change", "logout", "whoami"]
    endpoint: str                         # enum of this run's endpoint refs: "E01" to "E40"

class WireProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invariant_id: str                     # enum of the catalogue ids
    endpoint: str                         # enum, as above
    bindings: list[RoleBinding]
    confidence: float
    evidence: list[str]                   # enum of evidence refs sent in the prompt

class WireReply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    proposals: list[WireProposal]

def build_schema(refs: EndpointRefs) -> dict[str, Any]: ...        # JSON schema with enums filled in
def to_candidates(reply: WireReply, refs: EndpointRefs) -> list[InvariantCandidate]: ...

@dataclass(frozen=True)
class LlmCall:
    task: str
    source: Literal["live", "replay", "rules"]
    model: str
    stop_reason: str
    attempts: int
    latency_ms: float
    input_tokens: int
    output_tokens: int
    fallback_reason: str = ""

class LLMRouter:                          # implements the existing LLMClient protocol
    def complete_json(self, task: str, system: str, payload: dict, tier: str = "small") -> dict: ...
    def provenance(self, task: str) -> dict[str, str]: ...
```

How it works:

- The model answers with short references such as `E07`, and the schema lists the only valid ones. It cannot invent an
  endpoint or add a free-text parameter.
- The request uses `output_config.format` with a JSON schema. That feature does not support number ranges or text
  lengths, so Pydantic checks those afterwards. The existing `validate_candidate` stays the last gate.
- The human sees the **catalogue's** rule text, not text from the model (fixes N6).
- Default model `claude-haiku-5-5`. One escalation to `claude-sonnet-5-5` if validation fails or confidence is low.
- `max_tokens` is 16,000, because thinking counts towards it. Effort is set explicitly, and `stop_reason` is checked
  before the content is read.
- At most four calls per deploy, 60 seconds each, one retry for 429, 529 and 5xx.
- The plan step no longer needs a model. A confirmed proposal already holds everything, so code builds the plan. The
  replay path for `plan_checks` stays for compatibility.

The call stays plain HTTP through the gateway. The Anthropic SDK would open its own connection, which breaks safety rule 3.

- **Error conditions:** `refusal`, `max_tokens`, a schema error, a timeout or an HTTP error each get their own reason and
  lead to M8. A missing key is reported before the run starts.
- **Security boundaries:** the API key is in memory only. The prompt has no passwords, emails, tokens or example values.
  Text from the target can influence a proposal, but only towards another listed option, and a human still confirms it.
  LLM calls have their own rate, time and health limits, separate from the target's.
- **Unit tests:** `tests/test_llm_schema.py`, `tests/test_llm_live_client.py` **[new]**, with a mock transport: every
  stop reason, unknown references, extra fields, retry, escalation, no key in the audit log, and an injected instruction
  inside an endpoint name.
- **Integration tests:** one supervised live run, recorded with `demo/record_live.py`. It is not part of CI.
- **Acceptance:** one real run is recorded with date, model, tokens and latency. Its output passes validation unedited and
  replaces the hand-authored fixture. The UI shows *live* only when the call was live.

### M8. Deterministic fallback

- **Responsibilities:** propose the same invariants from written rules when no model is available.
- **Inputs:** `ApiMap`, `fallback_rules.yaml`.
- **Outputs:** `InvariantCandidate`s with source `rules`.
- **Files:** `preflight/discovery/fallback.py`, `preflight/discovery/fallback_rules.yaml` **[new]**.

```python
@dataclass(frozen=True)
class Rule:
    invariant_id: str
    role: str                             # "target" or an identity role
    methods: frozenset[str]
    path_regex: str
    body_fields_any: frozenset[str]

def propose_by_rules(amap: dict[str, Any], rules: list[Rule]) -> Proposal: ...
```

| Mode | Source of proposals | Label on screen |
|---|---|---|
| `replay` (default, judge demo) | Saved file | "Replay", plus whether it was live-recorded or hand-authored |
| `live` | Model, then rules if it fails | "Live", or "Fallback rules" with the reason |
| `rules` | Rules only | "Rules, no AI" |

A run never changes mode silently. Two matching signals give confidence 0.7. One gives 0.5, which is below the existing
0.6 limit, so a human must confirm that item on its own.

- **Error conditions:** no match leaves the invariant unproposed and lists it as "not covered". Two equal matches are both
  proposed as low confidence.
- **Security boundaries:** same validation and same human confirmation as model output. No network access.
- **Unit tests:** `tests/test_fallback_rules.py` **[new]**: every invariant, ties, and no match.
- **Integration tests:** `tests/test_llm_live_client.py` **[new]**: a failing model leads to a completed run labelled as
  fallback.
- **Acceptance:** with no model, all eleven invariants are proposed on the synthetic target, and the UI, audit log and
  benchmark all say "rules".

### M9. Safety gateway integration

- **Responsibilities:** stay the single exit. Add the identity protections and fix N1 to N4.
- **Inputs:** a request plus caller label, purpose and optional `read_only` flag.
- **Outputs:** `GatewayResponse`, or a typed refusal. Both are audited.
- **Files:** `preflight/safety/gateway.py`, `preflight/safety/reserved_actions.yaml`, `preflight/safety/limits.yaml`
  **[change]**; `preflight/safety/scope.yaml` **[keep]**.

New order of checks. Steps marked * are new or changed.

1. Kill switch
2. Policy file hashes *(now covers every YAML file that affects a decision)*
3. Scope: scheme, host, port, method
4. * Canonical path: decode once, refuse double encoding, `..`, `//` and control characters. All later rules use the
   canonical path, and the same path is sent
5. * Forbidden actions: refused, with no approval option
6. * Subject guard: any email or account in an identity request must be on the synthetic allowlist
7. * `read_only` callers may send GET and HEAD only
8. Reserved actions: hold for a human
9. Rate limit and health backoff
10. Kill switch again
11. * Claim the approval in one atomic step, immediately before sending
12. Send with no redirects, no proxies and * no shared cookies
13. Audit with the F1 redactor

```python
class ForbiddenAction(GatewayError): ...
class SubjectViolation(GatewayError): ...

def send(self, method, url, *, headers=None, json_body=None, content=None, params=None,
         actor="agent", purpose="", approval_id=None, channel="target",
         principal: str = "", read_only: bool = False) -> GatewayResponse: ...

@dataclass(frozen=True)
class GatewayResponse:
    ...                                   # existing fields
    set_cookies: tuple[str, ...] = field(default=(), repr=False)
```

```yaml
# reserved_actions.yaml additions
identity_subjects:                        # the only addresses an identity request may name
  - '^victim-\d{2}@acme\.test$'
  - '^attacker@beta\.test$'
  - '^(new|attacker)-[a-z0-9]+@mail\.test$'   # new addresses used by email change tests
forbidden:
  - name: wallet_write
    methods: [POST, PUT, PATCH, DELETE]
    path_regex: '/(wallets?|balances?|top-?ups?|withdrawals?|withdraw|payouts?|transfers?|beneficiar(y|ies))(/|$)'
  - name: account_delete
    methods: [DELETE]
    path_regex: '/(users|accounts|members|tenants)(/|$)'
  - name: deploy_control
    methods: [POST, PUT, PATCH, DELETE]
    path_regex: '^/_deploy(/|$)'
reserved:   # added to the five existing rules
  - {name: password_reset_confirm, methods: [POST], path_regex: '/reset/confirm$'}
  - {name: email_change, methods: [POST, PUT, PATCH], path_regex: '/(email|email-change)(/|$)'}
  - {name: password_change, methods: [POST, PUT, PATCH], path_regex: '/password$'}
  - {name: session_revoke, methods: [POST, DELETE], path_regex: '/sessions(/|$)'}
```

A reset *request* and a logout are not held. The first only puts a message in a synthetic inbox, and the second only ends
the caller's own session. Both are still covered by scope, subject guard and audit.

- **Error conditions:** every refusal has its own type. `ApiClient` turns a refusal into an inconclusive check with a
  visible safety event, so a refused request no longer crashes the run.
- **Security boundaries:** this module **is** the boundary. URL parsing stays here because the egress guard bans `urllib`
  elsewhere.
- **Unit tests:** `tests/test_gateway_policy.py` **[new]**: each case in section 3, double encoding, wallet writes with an
  approval attached, subjects outside `.test`, read-only writes. `tests/test_gateway.py` **[keep]** still passes.
- **Integration tests:** `tests/test_live_gateway.py` **[change]**: cookies of two personas against the running target.
- **Acceptance:** N1 to N4 each have a test that fails on commit `0e37b46` and passes after the fix.

### M10. Human approval

- **Responsibilities:** show a person exactly what will be sent, record their decision, and release exactly that request.
- **Inputs:** held request with a redacted preview; a decision by a named human.
- **Outputs:** a decision record, and one single-use release.
- **Files:** `preflight/safety/approval.py`, `preflight/safety/killswitch.py`, `preflight/discovery/rulebook.py`
  **[change]**; `preflight/safety/decisions.py` **[new]**.

```python
@dataclass(frozen=True)
class ApprovalPreview:                    # everything here is already redacted
    rule: str
    method: str
    path: str
    principal: str                        # "attacker (copied cookie of victim-07)"
    body: dict[str, Any]                  # amounts visible, secrets masked
    invariant_id: str
    variation: str
    expected_safe_result: str             # "should be refused with 401 or 403"

@dataclass(frozen=True)
class Decision:
    kind: Literal["approve", "deny", "confirm", "reject", "release", "kill"]
    subject_id: str
    by: str
    reason: str
    ts: float
    audit_head: str                       # latest audit hash at that moment, so a cut log is noticed

class DecisionStore:                      # decisions.jsonl, hash-chained with the existing AuditLog
    def record(self, d: Decision) -> None: ...          # human side only
    def for_subject(self, subject_id: str) -> Decision | None: ...

class ApprovalQueue:
    @staticmethod
    def fingerprint(method, url, params, body, principal="", credential_digest="") -> str: ...
    def claim(self, approval_id: str, fp: str) -> bool: ...   # check and consume in one step
```

The agent writes requests, and humans write decisions, to separate files. When the agent uses a decision it copies the
name, time and reason into the main audit chain.

Estimated load: about 30 to 40 more approvals per full run, on top of 57 today. The main ways to keep this workable are:

- A check that was just retested on a build is not repeated by the sweep on the same build.
- `run_demo.py --manual-rules identity`: a person decides the identity actions and `demo-operator` handles the booking
  setup. The screen shows who decided each one.

- **Error conditions:** expired, denied, already used or changed requests are refused. A broken decision chain, or a stored
  audit hash that is missing from the audit log, engages the kill switch.
- **Security boundaries:** names are checked as whole words against a blocklist that also covers `ai` and `claude`. This
  does not prove identity; the real protection is the guard test plus process separation. Release of the kill switch
  needs a named human.
- **Unit tests:** `tests/test_decisions.py` **[new]**, `tests/test_approval.py` **[change]**: two threads, different
  callers, tampered chain, and a rate-limited request that keeps its approval.
- **Integration tests:** `tests/test_ui_and_bench.py` **[change]**: approve, deny, reject and release through the API.
- **Acceptance:** of 200 concurrent attempts to use one approval, exactly one succeeds. Every decision appears in the audit
  chain with a name.

### M11. Evidence verification

- **Responsibilities:** decide between finding, clean and inconclusive. Check that the evidence is complete, independent
  and present in the audit log before any ticket is filed.
- **Inputs:** `CheckResult`s for each variation, and the audit log.
- **Outputs:** `Verdict` with the variations that ran, and an `EvidenceBundle`.
- **Files:** `preflight/execution/verifier.py` **[change]**, `preflight/execution/evidence.py` **[new]**.

| Result | Condition |
|---|---|
| **Finding** | Control passed, variation violated the rule in two independent trials, and the evidence check passed |
| **Clean** | Control passed and **every** listed variation was refused with a clear client error, or answered safely |
| **Inconclusive** | Everything else, including any 429, 5xx or timeout in a control or variation (fixes N5) |

Two trials are independent when they share no session and no created resource or victim. Trial 2 always logs in again,
for all eleven invariants.

```python
@dataclass(frozen=True)
class EvidenceBundle:
    finding_key: str
    control_ids: tuple[str, ...]          # gateway request ids
    trial_ids: tuple[tuple[str, ...], tuple[str, ...]]
    subjects: tuple[str, str]             # aliases; must differ where the check creates state
    graph_breaks: tuple[ContinuityBreak, ...]
    digest: str                           # SHA-256 of the redacted bundle

def check_evidence(bundle: EvidenceBundle, audit_path: Path) -> list[str]: ...   # empty list: valid
```

- **Error conditions:** a missing audit entry, a different status, a shared session or a broken chain turns the finding
  into inconclusive and is logged as `evidence_rejected`.
- **Security boundaries:** this is the only place a finding can be declared. No model output is an input.
- **Unit tests:** `tests/test_evidence.py` **[new]**: each rejection reason, and 400, 429, 500 and 503 for the variation.
- **Integration tests:** `tests/test_checks.py` **[change]**: trial 2 uses a new session for every check.
- **Acceptance:** every ticket's requests can be found in the audit log with the same status. No 429 or 5xx is ever
  reported as clean.

### M12. Ticket generation

- **Responsibilities:** create one clear ticket per root cause, avoid duplicates, and keep its history.
- **Inputs:** finding, evidence bundle, severity, blast radius, patch advice, owner.
- **Outputs:** `out/tickets.json` and one Markdown file per ticket.
- **Files:** `preflight/reporting/tickets.py`, `preflight/triage/triage.py`, `preflight/triage/severity.yaml`,
  `preflight/triage/ownership.yaml` **[change]**.

```python
class Ticket(BaseModel):                  # typed version of today's dict; same field names, plus:
    id: str                               # FIND-INV-09, or FIND-INV-09-4c1e for a second endpoint
    variation: str
    precondition: str                     # "attacker already has a copied session cookie"
    takeover_proven: bool
    attack_path: list[str]                # aliases from the graph
    blast_radius: BlastRadius | None
    patch: PatchAdvice
    evidence_digest: str
    confirmed_by: str
    approved_by: list[str]
    status: Literal["Open", "Reopened", "Resolved"]
```

- A takeover chain is part of its root cause ticket. It is not filed or counted twice.
- A finding that returns after *Resolved* becomes *Reopened*.
- Owner, endpoint and curl all come from the violating request.

- **Error conditions:** an invalid ticket is not written; the run shows the reason. Writes are locked and atomic.
- **Security boundaries:** redacted input only. The curl command uses placeholders for tokens and cookies.
- **Unit tests:** `tests/test_triage_reporting.py` **[change]**: unique ids, reopen, and matching owner and endpoint.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: ticket contents for each identity invariant.
- **Acceptance:** every ticket has evidence, impact, severity, owner, fix and reproduction. Someone outside the team can
  follow one without help.

### M13. Business blast radius

- **Responsibilities:** show what a proven takeover could reach, and keep measured facts apart from assumptions.
- **Inputs:** read-only answers received with the hijacked session, and `blast_radius.yaml`.
- **Outputs:** `BlastRadius` and a severity input.
- **Files:** `preflight/triage/blast_radius.py`, `preflight/triage/blast_radius.yaml` **[new]**.

```python
class Observed(BaseModel):                # measured in this run
    role: str
    bookings_visible: int
    booking_value_inr: float
    customer_records_visible: int
    wallet_balance_inr: float | None      # None: not readable

class Assumed(BaseModel):                 # from YAML, shown with the word "assumption"
    accounts_with_same_weakness: int
    basis: str

class BlastRadius(BaseModel):
    observed: Observed
    assumed: Assumed
    money_in_reach_inr: float
    level: Literal["low", "medium", "high", "critical"]
    formula: str                          # shown in the ticket

def calculate(reads: list[Exchange], cfg: BlastConfig) -> BlastRadius: ...
```

Calculation:

1. `money_in_reach_inr` = wallet balance, plus the paid value of visible bookings **only if** the hijacked role can refund
   or cancel them.
2. The level is the highest threshold reached in `blast_radius.yaml`, for money or for customer records.
3. A proven takeover is always *critical*. An unproven one keeps its base severity.
4. The estimate for all accounts is shown separately and never changes the severity.

- **Error conditions:** a failed read gives "unknown", not zero.
- **Security boundaries:** GET only, at most five reads. Only counts and sums are stored, never rows.
- **Unit tests:** `tests/test_blast_radius.py` **[new]**: thresholds, role effect, unknown values, and labels.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: the figures match the synthetic data.
- **Acceptance:** each number can be recalculated by hand from the ticket, and every assumption is labelled.

### M14. Patch recommendations

- **Responsibilities:** tell the owner how to fix the exact variation that failed, and how to test the fix.
- **Inputs:** invariant kind, variation, endpoint and field names.
- **Outputs:** `PatchAdvice`.
- **Files:** `preflight/reporting/patches.py`, `preflight/reporting/patches.yaml` **[new]**. `fixes.yaml` **[keep]** remains
  the short summary.

```python
class PatchAdvice(BaseModel):
    summary: str
    steps: list[str]
    example: str                          # short framework-neutral example
    regression_test: str                  # what the team should add to their own tests
    source: Literal["reviewed template"] = "reviewed template"

def advise(kind: str, variation: str, endpoint: str) -> PatchAdvice: ...
```

The agent sees HTTP behaviour and not source code, so advice is a reviewed template. The ticket says this. No code is
changed and no pull request is opened.

- **Error conditions:** a missing template falls back to `fixes.yaml`. A test fails if any variation has no template.
- **Security boundaries:** fixed text with checked placeholders. No model writes fix instructions.
- **Unit tests:** `tests/test_patches.py` **[new]**: a template exists for every kind and variation.
- **Integration tests:** `tests/test_identity_e2e.py` **[new]**: the advice matches the failed variation.
- **Acceptance:** applying the advice to the vulnerable target makes the retest pass.

### M15. Post-deployment retesting

- **Responsibilities:** retest every open ticket after each deploy, reopen returning problems, and separate regressions
  from false positives.
- **Inputs:** open and resolved tickets with their stored plan and variation, and the new version.
- **Outputs:** ticket status, history and a regression count.
- **Files:** `preflight/reporting/retest.py`, `preflight/orchestrator/machine.py` **[change]**.

```python
@dataclass(frozen=True)
class RetestResult:
    ticket_id: str
    version: str
    outcome: Literal["resolved", "still_open", "reopened", "inconclusive"]
    variations_run: tuple[str, ...]
    reason: str

def retest_ticket(ctx: CheckContext, store: TicketStore, ticket_id: str, version: str) -> RetestResult: ...
```

- A ticket is resolved only if the control passes and **all** variations of that check are safe. This prevents a partial
  fix from closing it.
- A new finding on a later build is a **regression** and gets a ticket. It counts as a **false positive** only if the
  ground truth says that build is safe. That decision belongs to `bench/`, not to the agent.
- Plans are stored in the ticket, so a new run can retest old tickets.

- **Error conditions:** a removed endpoint (404 or 410 in the control) gives inconclusive with the note "endpoint removed,
  needs a person to close".
- **Security boundaries:** same approvals as the first run. An old approval is never reused.
- **Unit tests:** `tests/test_retest_loop.py` **[new]**: partial fix, reopen, removed endpoint and inconclusive.
- **Integration tests:** `tests/test_continuous_deploys_e2e.py` **[new]**: vulnerable, fixed, then broken again.
- **Acceptance:** the sequence vulnerable, fixed, broken gives Open, Resolved, Reopened on the same ticket.

### M16. Independent blind evaluation

- **Responsibilities:** measure the agent on issues its developers have not seen, and publish the result whatever it is.
- **Inputs:** a target image built by the planter, a sealed manifest, and the agent's output files.
- **Outputs:** `docs/BLIND_RESULTS.md` with misses listed.
- **Files:** `bench/blind.py`, `bench/blind_manifest.schema.json`, `docs/BLIND_PROTOCOL.md` **[new]**;
  `bench/score.py` **[change]**.

```python
class PlantedIssue(BaseModel):
    id: str
    method: str
    endpoint: str
    rule: str                             # plain description of the broken rule
    in_catalogue: bool
    decoy: bool = False                   # looks wrong but is safe; used to count false positives

class BlindScore(BaseModel):
    agent_commit: str
    manifest_sha256: str
    mode: Literal["live", "replay", "rules"]
    runs: int
    true_positives: int
    false_positives: int
    missed: list[str]
    first_proof_s: tuple[float, float, float]      # min, median, max
```

Protocol:

1. The planter is a person who does not work on the agent. They plant 8 to 12 issues, including at least 3 on identity, 2
   decoys and 2 outside the catalogue.
2. They keep the manifest private and publish only its SHA-256.
3. The team freezes and records the agent commit.
4. The agent runs three times in `live` mode and once in `rules` mode.
5. The planter reveals the manifest. The hash is checked, and then the scorer runs.
6. Results are published with counts, not percentages alone. If the agent is changed afterwards, the old result stays and
   the next run needs new issues.

A match needs the same method, endpoint and broken rule. Matching by invariant id alone, as today, is removed.

- **Error conditions:** a wrong hash, a changed agent commit or a failed run stops scoring. A failed run never overwrites a
  published result.
- **Security boundaries:** the manifest never enters the repo, the agent image or an AI assistant's context before step 5.
- **Unit tests:** `tests/test_blind_eval.py` **[new]**: matching, decoys, hash mismatch, and failed runs.
- **Integration tests:** a rehearsal with a small public manifest.
- **Acceptance:** one complete blind run is published, with its hash dated before the run.

### M17. Docker Compose

- **Responsibilities:** start everything with one command and add container-level limits to the code-level ones.
- **Inputs:** the repo and Docker.
- **Outputs:** a running demo at `http://127.0.0.1:8001`.
- **Files:** `Dockerfile`, `docker-compose.yml`, `.dockerignore` **[new]**; `demo/run_demo.py` **[change]** (`--no-spawn`).

| Service | Network | Volumes | Contains |
|---|---|---|---|
| `netns` | `sealed` (no internet) | None | Nothing. It only holds the shared network |
| `target` | Shares `netns` | `inputs` read-write | `target/` |
| `agent` | Shares `netns` | `out` read-write, `decisions` **read-only**, `inputs` read-only | `preflight/`, config and recordings |
| `ui` | `edge`, published on `127.0.0.1:8001` only | `out` read-only, `decisions` read-write | `preflight/` |
| `demo` (profile `demo`) | Shares `netns` | `out` read-write, `decisions` read-write | `demo/`, `bench/`, `target/`, `preflight/`. No `seeds/` |

`decisions` is its own volume, mounted at `out/decisions`.


- Sharing one network means the agent still reaches the target at `127.0.0.1:8000`, so **`scope.yaml` does not change**.
- The separate `netns` service lets the target restart without cutting off the agent.
- All containers run as a normal user with a read-only file system, no extra capabilities and a process limit.
- **Compose is always sealed and uses replay or rules.** A live LLM run uses the agent on the host, because giving the
  agent internet access here would also give it to the target.

Commands: `docker compose --profile demo up` for the scripted demo, `docker compose up` for manual decisions.

The parts that `test_compose_policy.py` checks:

```yaml
networks:
  sealed: {internal: true}
  edge: {}
services:
  netns: {networks: [sealed]}
  agent:
    network_mode: "service:netns"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment: {PREFLIGHT_LLM_MODE: replay}      # replay or rules; live is refused here
    volumes: ["out:/app/out", "decisions:/app/out/decisions:ro", "inputs:/app/inputs:ro"]
  ui:
    networks: [edge]
    ports: ["127.0.0.1:8001:8001"]
    volumes: ["out:/app/out:ro", "decisions:/app/out/decisions"]
```

- **Error conditions:** health checks delay the agent until the target answers. A failed run returns a non-zero exit code.
- **Security boundaries:** the agent cannot write decisions, cannot reach the internet, and has no seeds, target source or
  scorer in its image.
- **Unit tests:** `tests/test_compose_policy.py` **[new]**: reads the YAML and checks networks, volumes, ports and users.
  It needs no Docker.
- **Integration tests:** a CI job runs the demo profile and checks that an outside connection from the agent fails.
- **Acceptance:** from a fresh clone, one command completes the loop, and the agent image contains none of the private
  folders.

This layout has **not been tried**. Docker's engine was not running on this machine during the design work.

### M18. Executive control room

- **Responsibilities:** answer an executive's questions on one screen, and keep the operator view for decisions.
- **Inputs:** files in `out/`, and decisions by people.
- **Outputs:** two views and the decision API.
- **Files:** `preflight/ui/views.py`, `preflight/ui/static/executive.html` **[new]**; `preflight/ui/server.py`,
  `preflight/ui/static/index.html` **[change]**.

| Question | Shown as |
|---|---|
| Can we release? | Yes, No or Unknown, with one sentence |
| Can someone take over an account? | Proven, Not proven or Not tested, with the attack path drawn step by step |
| What is at risk? | Money in reach and customer records, with assumptions marked |
| How fast did we know? | Time from deploy to first proof |
| Is it fixed? | Open, Resolved and Reopened, with the version |
| Can I trust this? | AI source, who approved, requests refused, audit chain status |

```python
class Fact(BaseModel):
    value: str | float | int | None
    status: Literal["known", "unknown", "not_tested"]

class ExecutiveView(BaseModel):
    release: Literal["yes", "no", "unknown"]
    release_reason: str
    takeover: Fact
    money_in_reach_inr: Fact
    records_in_reach: Fact
    first_proof_s: Fact
    tickets: dict[str, int]
    ai_source: Literal["live", "replay", "rules", "unknown"]
    decided_by: list[str]
    audit_chain: Fact
    attack_path: list[str]
    inventory: dict[str, int]

def build_executive_view(out: Path) -> ExecutiveView: ...    # served at GET /api/executive
```

Release rule: **no** if any critical or high ticket is open, **unknown** if any check is inconclusive or has not run,
otherwise **yes**. Missing data is never shown as healthy.

The operator view gains the full approval preview (M10), a way to reject an invariant, and kill switch release.

- **Error conditions:** a half-written audit line is skipped and counted. Missing files show "unknown".
- **Security boundaries:** every change needs a per-run token, printed in the terminal at start. The server checks the
  `Host` header. Text is inserted as text, never as HTML. No outside scripts or fonts, so it works offline.
- **Unit tests:** `tests/test_ui_executive.py` **[new]**: the release rule, missing data, token, host, and script text in a
  ticket.
- **Integration tests:** `tests/test_ui_and_bench.py` **[change]**. The page itself is checked by hand before the demo.
- **Acceptance:** a person who has not seen the product can answer the six questions in one minute.

## 8. Changes to the synthetic target

The target needs identity features before they can be tested. Each weakness has its own switch, as the existing ones do.

| Route | Purpose |
|---|---|
| `POST /api/v1/auth/login` **[change]** | Also sets a session cookie. The bearer token stays |
| `POST /api/v1/auth/reset` | Puts a reset token in the account's synthetic inbox |
| `POST /api/v1/auth/reset/confirm` | Sets a new password |
| `POST /api/v1/me/password` | Changes the password with the current one |
| `POST /api/v1/me/email`, `POST /api/v1/me/email/confirm` | Changes the email in two steps |
| `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions` | Lists or ends all sessions |
| `GET /api/v1/wallet` | Read-only balance |
| `GET /_inbox/{address}` | Synthetic mailbox. Needs that mailbox's own key |

| Switch | Weakness | Found by |
|---|---|---|
| S19 (exists) | Session survives logout | INV-11 `after_logout` |
| S21 | Reset token is not tied to its account | INV-09 `swapped_account` |
| S22 | Reset token can be reused | INV-09 `reused_token` |
| S23 | Email change needs no password | INV-10 `no_fresh_proof` |
| S24 | Email changes before it is confirmed | INV-10 `unconfirmed_change` |
| S25 | Sessions survive a password change or reset | INV-11 `after_password_change`, `after_reset` |

- **Per-account passwords:** login currently compares every account with one shared constant. Each account needs its own.
- **Disposable victims:** 60 generated accounts that own no bookings, each with its own password and inbox key. At up to 16
  victims per deploy, this covers three deploys. A demo start resets the target and restores them.
- **Also update:** the front-end bundle, the HAR and `target/gen_data.py`, so that recon finds the routes from evidence.
- **Cookie trap:** the HAR recorder uses one HTTP client for all users. Once login sets a cookie it needs the same fix as
  N1.
- **Needs a human:** `test_target_data.py` requires every switch to have an entry in the private seed list. A team member
  must add S21 to S25 there. The agent's developers and assistants should not.

Tests: `tests/test_identity_target.py` **[new]** and `tests/test_target_bugs.py` **[change]**.

## 9. Files written at run time

| File | Written by | Purpose |
|---|---|---|
| `out/state.json`, `out/rulebook.json`, `out/approvals.json`, `out/tickets.json`, `out/audit.jsonl` **[keep]** | Agent | As today |
| `out/decisions/decisions.jsonl` **[new]** | UI, CLI or `demo-operator` | Human decisions, hash-chained |
| `out/decisions/KILL` **[new]** | UI or CLI | Stop request from a person. `out/KILL` still works |
| `out/snapshots/<version>.json` **[new]** | Agent | API shape per deploy |
| `out/inventory.json` **[new]** | Agent | Shadow and zombie report |
| `out/identity_graph.json` **[new]** | Agent | Graph with aliases only |
| `out/llm_calls.jsonl` **[new]** | Agent | Source, model, tokens, latency. No prompts |

## 10. Build order and cut line

Estimates use the audit's scale: S is under half a day, M about a day, L two days or more.

| Phase | Work | Size | Can start when |
|---|---|---|---|
| 1 | F1, F2, M9, M10, N5 (part of M11) | L | Approved |
| 2 | F3, F4, F5, rest of M11 | M | Phase 1 |
| 3 | Target identity routes, M2, M3, M1 | L | Phase 1 |
| 4 | M12, M13, M14 | M | Phase 3 |
| 5 | M4, M5, M6, M15 | L | Phase 2 |
| 6 | M7, M8 | M | Phase 2. The live run needs an API key |
| 7 | M18 | M | Phase 4 |
| 8 | M17 | M | Phase 1. Final check after phase 7 |
| 9 | M16 | M | Everything else frozen. The planter can start now |

**Phase 1 comes first without exception.** Reset tokens and cookies must not exist in the system until redaction and cookie
separation work.

If time runs short, cut in this order:

1. `v2` guesses and the hidden path list in M4
2. `unconfirmed_change` in INV-10
3. Escalation to the larger model in M7
4. The Compose CI job, keeping Compose itself

Do not cut phase 1, one complete takeover chain, the live run or the blind evaluation.

## 11. Risks

| Risk | Effect | Response |
|---|---|---|
| Phases 3 and 5 both change `machine.py` and `checks.py` | Merge conflicts | One owner for `machine.py`. Phase 5 starts after the F4 change lands |
| More approvals make the demo slow | Judges lose interest | `--manual-rules identity`, and a rehearsed path |
| Longer runs: about 200 more requests at 5 per second, an estimate | Demo time roughly doubles from 45 s | Test changed endpoints first, so the first proof stays early |
| The model refuses a security-related prompt | No live proposals | Prompts describe business rules, not attacks. Refusal leads to the labelled fallback |
| The graph looks like decoration | Judges discount it | It can veto a finding, and the demo shows one case |
| Blind results are poor | Weak headline | Publish them anyway. The plan says so in advance |
| Compose design does not work as drawn | Late surprise | Try the network layout on the first day of phase 8 |

## 12. Decisions to approve

| # | Decision | Recommendation | Alternative |
|---|---|---|---|
| D1 | Three invariants for four topics | Cookie replay is tested inside INV-11. Alone, a working copied cookie is normal behaviour | A fourth invariant that repeats INV-11 |
| D2 | One approval per exact request | Keep it. About 30 to 40 more clicks per full run | Approve a whole scenario at once. Faster, but weaker than today's rule |
| D3 | Disposable victims | A new account per trial. No restore step | Restore accounts afterwards. More requests, and fragile |
| D4 | Read-only wallet in the target | Add the `GET` route only | No wallet. The blast radius then covers bookings only |
| D5 | Compose is always sealed | Live LLM runs happen on the host | Internet access inside Compose, which the target would share |
| D6 | No model in the planning step | Build plans in code from the confirmed proposal | Keep a second model call that adds cost but no information |
| D7 | Blind planter | Name a person now. They must not work on the agent | No blind result, which judges are likely to question |
