# Identity threat model

**Status: in use, rows last reviewed 2026-12-15** against commit `0e37b46`. The identity and session checks landed on `main` in `a585d37`; rows have not been re-checked against it.
Design details are in [ROUND2_ARCHITECTURE.md](ROUND2_ARCHITECTURE.md). Module numbers such as M9 refer to it.

This document covers two separate questions:

- **Part A:** how can someone take over an account on a B2B travel platform, and which of those ways will Preflight test?
- **Part B:** how could Preflight itself be misused or misled while it tests identity?

All accounts, mailboxes, money and bookings are synthetic. Nothing here describes TBO's real systems.

## Part A. Account takeover on the platform

### A1. What an attacker wants

| Asset | Why it matters |
|---|---|
| A working session | Full use of the account with no password |
| The account's email address | Whoever controls it controls every later password reset |
| Password reset tokens | One token can replace the password |
| Bookings and customer records | Names, contact details and passport numbers of travellers |
| Wallet balance and paid bookings | Direct money loss |

One agent account often serves many travellers, so a single takeover can affect far more than one person.

### A2. Who attacks

| Attacker | Starting point | Tested |
|---|---|---|
| Outsider | No account, only public routes | Partly: anonymous access to old versions (INV-02) |
| Another agency's user | A valid account in a different tenant | Yes: INV-09 |
| Holder of a copied session cookie | Cookie from malware, a shared computer or a proxy | Yes: INV-10 and INV-11. The theft itself is simulated |
| Low-privilege insider | Sub-agent in the same tenant | Yes: INV-03 |
| Support staff or an administrator | Legitimate high privilege | No |

### A3. Trust boundaries

```mermaid
flowchart LR
    subgraph public["Anyone"]
        A["Attacker browser"]
        V["Victim browser"]
    end
    subgraph platform["Platform (synthetic target)"]
        L["Login and sessions"]
        R["Password reset"]
        E["Email change"]
        D["Bookings, wallet, customers"]
    end
    subgraph mail["Mailboxes"]
        VI["Victim inbox"]
        AI["Attacker inbox"]
    end
    A -- "1: own account or copied cookie" --> L
    V --> L
    A --> R
    A --> E
    R -- "2: token must reach only the owner" --> VI
    E -- "3: new address must be confirmed" --> AI
    L -- "4: session must belong to the owner" --> D
```

The four numbered crossings are where the three invariants apply: 1 and 4 for INV-11, 2 for INV-09, 3 for INV-10.

### A4. Threats and coverage

| # | Threat | Invariant and variation | Graph rule | Result if it works |
|---|---|---|---|---|
| T1 | A reset token issued to the attacker is accepted for the victim's account | INV-09 `swapped_account` | C2 | Takeover with no access to the victim's data |
| T2 | A used reset token works again | INV-09 `reused_token` | C3 | Takeover from an old email or a log file |
| T3 | The email can be changed with only a session | INV-10 `no_fresh_proof` | C5 | A short-lived cookie becomes permanent control |
| T4 | The new email is active before it is confirmed | INV-10 `unconfirmed_change` | C5 | Control moves to an address that nobody verified |
| T5 | A copied cookie works after logout | INV-11 `after_logout` | C4 | The victim believes they are safe, but they are not |
| T6 | A copied cookie works after a password change or reset | INV-11 `after_password_change`, `after_reset` | C4 | The usual recovery advice does not remove the attacker |
| T7 | An old API version returns bookings without login | INV-02 `anonymous_read` | Not used | Customer data exposed |

### A5. How single weaknesses combine

**Chain B is the main demo.** It turns a copied cookie into permanent control:

```mermaid
sequenceDiagram
    participant V as Victim
    participant A as Attacker (has a copied cookie)
    participant P as Platform
    V->>P: logs in
    Note over A: cookie copied. Simulated, not tested
    A->>P: change email, no password asked
    P-->>A: confirmation sent to the attacker's inbox
    A->>P: confirm new email
    A->>P: request password reset
    P-->>A: reset token sent to the attacker's inbox
    A->>P: set a new password, log in
    A->>P: GET /me returns the victim's user id
    Note over A,P: takeover proven. Only GET requests follow
```

| Chain | Weakness needed | One fix that stops it |
|---|---|---|
| ATO-A | T1 | Store the account with the token and take it from there, not from the request |
| ATO-B | T3 | Ask for the current password before an email change |
| ATO-C | T5 or T6 | End sessions on the server, not only in the browser |

### A6. What is not tested

A clean result says nothing about these. Tickets and the control room must not suggest otherwise.

| Not tested | Reason |
|---|---|
| How a cookie is really stolen (malware, XSS, proxies) | The test hands the cookie to the attacker persona |
| Phishing, SIM swap, support desk fraud | Needs real people |
| Password guessing and credential stuffing | High volume, against our load rules. Lockout is an existing weakness (S18) with no check |
| Whether reset tokens can be guessed | Needs many samples. Not claimed |
| Whether reset tokens expire | The test would have to wait for the full lifetime |
| MFA, single sign-on, refresh tokens, device binding | The target does not have them |
| Race conditions between two resets | Would need parallel requests |
| Cookie flags such as `HttpOnly` and `SameSite` | A possible later addition. Not a takeover by itself |

## Part B. Risks in Preflight itself

A tool that resets passwords and replays cookies must be safer than the system it tests.

### B1. What must be protected

| Asset | Risk |
|---|---|
| Permission to send risky requests | Sending something that no human approved |
| Scope | Reaching a real system |
| Synthetic credentials and evidence | Leaking into files, tickets, prompts or the screen |
| Honest results | A false finding, or a false *clean* |
| The blind issue list | Seeing the answers in advance |

### B2. Threats and controls

Status **open** means the weakness exists in the current code. Evidence is in the
[audit](ROUND2_BASELINE_AUDIT.md) or in [section 3 of the architecture](ROUND2_ARCHITECTURE.md#3-findings-that-shaped-the-design).

| # | Threat | Today | Control | Planned test |
|---|---|---|---|---|
| P1 | One persona's cookie is sent with another persona's request, so a takeover is "proven" by accident | **Open** (N1) | No shared cookies in the gateway. Each persona holds its own (M9, M3) | `test_gateway_policy.py` |
| P2 | An encoded path avoids the approval rules | **Open** (N2) | Canonical path before every rule (M9) | `test_gateway_policy.py` |
| P3 | The agent deploys a build with a token it found | **Open** (N3) | `/_deploy` is forbidden, with no approval option (M9) | `test_gateway_policy.py` |
| P4 | An approval for one caller is used by another | **Open** (N4) | The caller is part of the fingerprint (M10) | `test_approval.py` |
| P5 | An approval is used twice at the same moment | **Open**, not reachable while the run is single-threaded | Atomic claim (M10) | `test_approval.py` |
| P6 | Agent code approves its own request | Controlled by a guard test | Guard test, plus a read-only decisions volume in Docker (M17) | `test_no_auto_approve.py`, `test_compose_policy.py` |
| P7 | Secrets appear in tickets, the audit log or the screen | **Open** (audit section F, item 1) | One redactor with exact-value masking (F1) | `test_redaction.py` |
| P8 | Secrets or emails are sent to the LLM | **Open** for emails | Reduced map with no example values (M7) | `test_llm_schema.py` |
| P9 | Text in a log, bundle or field name instructs the model | Partly controlled by the catalogue | Closed list of answers, catalogue text shown to the human, human confirmation (M7) | `test_llm_live_client.py` |
| P10 | A crash or rate limit is reported as *clean* | **Open** (N5) | 429 and 5xx are always inconclusive (M11) | `test_evidence.py` |
| P11 | An identity request reaches a real person's address | Controlled by host scope | Subject allowlist with `.test` addresses only (M9) | `test_gateway_policy.py` |
| P12 | A hijacked session changes a wallet or a booking | Not reachable: the target has no wallet | Forbidden rules, GET-only sessions, scenario validator (M9, M3) | `test_gateway_policy.py`, `test_ato_engine.py` |
| P13 | The attacker persona reads the victim's inbox, which makes the proof worthless | New risk | Separate inbox keys. The graph rejects the path (M2, M3) | `test_ato_engine.py` |
| P14 | Developers or the agent see the blind issues | Guard test for `seeds/` | Sealed manifest, separate planter, image without private folders (M16, M17) | `test_seed_isolation.py`, `test_blind_eval.py` |
| P15 | Someone else uses the control room to approve | **Open** (audit section I) | Per-run token and `Host` check, local port only (M18) | `test_ui_executive.py` |
| P16 | The audit log is cut or replaced | **Open** (audit section F, item 5) | Each human decision also stores the latest audit hash, in a file the agent does not write. The final hash is printed at the end of the run (M10) | `test_decisions.py` |
| P17 | Load from discovery disturbs the target | Rate limit and backoff | Probe budget of 60, safe methods only (M4) | `test_discovery_prober.py` |

### B3. Rules for identity tests

1. Use only generated victim accounts. Never reuse one in a second trial.
2. Keep each persona's credentials separate, in memory only.
3. Ask a human before every reset confirmation, password change, email change and session revocation.
4. Stop at the first refusal.
5. Prove a takeover with `GET /me`, then read at most five resources.
6. Never pay, refund, cancel, book, withdraw or delete with a hijacked session.
7. Store counts and sums, not customer rows.
8. Say in every ticket what was simulated.

### B4. Remaining risks

| Risk | Why it remains | Accepted because |
|---|---|---|
| A typed name does not prove who approved | There is no login for operators | The tool is local, for a demo. A real deployment needs single sign-on |
| Outside Docker, the agent process could edit the decision file directly | Same user and same disk | The guard test blocks it in code, and the hash chain shows later edits. Docker closes it |
| The anchored audit hash is stored on the same machine | No outside service is used offline | It detects accidents and simple edits. Entries after the last decision are covered only by the printed hash |
| Our own team wrote the three scenarios and the target | Round 2 time limit | The blind evaluation measures this directly |
| Five rules cannot describe every identity failure | Kept small so that people can review them | Section A6 states the limits |
