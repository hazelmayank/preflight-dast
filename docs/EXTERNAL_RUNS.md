# Runs that involve software we did not write

`docs/BENCHMARKS.md` is about our own test app. This page holds the results that involve someone else's software:
Preflight on a public app, a real language model as the proposer, and a public scanner on our app. All targets ran on
the local machine (loopback), with synthetic accounts.

## 1. Preflight on VAmPI (third-party app, first full run)

[VAmPI](https://github.com/erev0s/VAmPI) is a public, deliberately flawed API for training. We did not write
it, and nothing in `preflight/` names it. The agent gets a config file that describes the app (login route,
field names, who owns a record: `bench/vampi/config.yaml`) and a recording of two ordinary users. It gets no
API document and no list of flaws.

**This is not a blind test.** VAmPI's flaws are public, so we call it a third-party app, first run. The agent's
commit was fixed before the run, and the first result is published as it came.

| | |
|---|---|
| Date | 2026-12-27 |
| Agent commit | `3af5adf` |
| VAmPI commit | `9d79f9d` |
| Proposals from | the team's rules (`knowledge.yaml`); no model was called |
| Whole loop (detect, map, check, ticket, retest) | 22 s |
| Endpoints mapped with no spec | 10 |
| Requests sent / outside the scope | 161 / **0** |
| Human approvals (scripted `bench-operator`) | 48 single requests, 4 check plans |
| Audit chain valid | True (499 entries) |

Raw result: `bench/results/vampi_first_run.json`.

### What the checks said

After the first cycle VAmPI is switched to its own secure mode, which plays the part of the fix.

| Check | Vulnerable mode | Secure mode |
|---|---|---|
| INV-02 tenant isolation, `GET /books/v1/{book_title}` | confirmed twice, high | **Resolved** by the automatic retest |
| INV-26 login hardening, `POST /users/v1/login` | confirmed twice, medium | still open |
| INV-31 login rate limit, `POST /users/v1/login` | confirmed twice, low | still open |
| INV-16 no internals in errors, `GET /books/v1/{book_title}` | clean | clean |
| INV-16 no internals in errors, `GET /users/v1/{username}` | clean | clean |

VAmPI's own code says that some of its flaws stay in secure mode. So the two open tickets are reported as still
open. They are not counted as fixed, and not as false positives either.

### Against VAmPI's own list: 3 of 9

`bench/vampi/run.py` compares the tickets with the nine flaws in VAmPI's README, after the run only.

| Flaw in VAmPI's README | Found | Why not |
|---|---|---|
| Broken object level authorization | **yes** (INV-02) | |
| User and password enumeration | **yes** (INV-26) | |
| Lack of resources and rate limiting | **yes** (INV-31) | |
| SQL injection | no | we have a check, but our rules did not propose it on this app |
| Unauthorized password change | no | we have a check, but our rules did not propose it on this app |
| Mass assignment | no | our check covers updates of a record, not sign-up |
| Data exposure through the debug endpoint | no | the endpoint was not in the recording, and discovery did not find it |
| Weak token signing key | no | we have no check for it |
| Denial of service through a regular expression | no | we have no check, and the rules of engagement forbid denial-of-service tests |

What we take from it: the loop, the safety layer and the retest work on an app we did not write. Coverage there
is lower than on our own app. The rules were written with our own app in mind, and this shows it.

Run it yourself (WSL or Linux; the commands are at the top of `bench/vampi/run.py`):

```bash
python -m bench.vampi.run --vampi ~/vampi/VAmPI --python ~/vampi/venv/bin/python
```

### The same app with a real model as the proposer

First run with a live model: 2026-12-27, `openai/gpt-oss-120b` through Groq's API, agent commit `f270162`, same
VAmPI commit, same config and recording.

| | |
|---|---|
| Whole loop | 25 s |
| Checks the model suggested | 12 (INV-03 on ten endpoints, INV-08 on two) |
| Refused by validation | 0 |
| Same as a check our rules proposed | 0 |
| Result of those 12 checks | all **inconclusive**: this app has no test accounts with the roles they need |
| Confirmed findings | the same three as above, all from our rules: still **3 of 9** |
| Requests sent / outside the scope | 163 / **0** |
| Audit chain valid | True (533 entries) |

The model did not raise coverage here. The checks that would match the missed flaws were not among its suggestions.
Raw result: `bench/results/vampi_live_model_first_run.json` (it carries a note that corrects the commit id the
runner wrote).

An earlier read-only probe of VAmPI (`bench/results/vampi_blind.json`) only checked that the gateway and the
route introspection work there. The file name says "blind"; for the reason above we no longer use that word.

## 2. A real language model as the proposer, on our own app

First live run: 2026-12-27, `openai/gpt-oss-120b` through Groq's API, `python -m demo.run_demo --llm groq`. The first
answer is published as it came: `demo/recordings/live/propose_invariants.json`. The offline demo replays it.

| | |
|---|---|
| Calls in the whole demo (4 deploys) | 2. The model is asked again only when the shape of the API changes |
| First question | 2,827 tokens in, 2,789 out: endpoint, field and parameter names only |
| Suggestions for `v1.0.0` | 30 |
| Refused by validation | 3 |
| Same as a check our rules proposed | 24 |
| Only from the model, over the whole run | 3, each with its own human decision |
| Result | 27 of 28 planted issues, no false positive on the fixed build, first proof after 8.8 s |

**What validation refused**, with the reason it gave:

- INV-06 on `POST .../pay`: it wrote a related endpoint as `POST /path`, where this parameter takes the path only.
- INV-07 on `POST .../cancel`: it added a parameter this check does not take.
- INV-30 on `POST /api/v1/me/password`: the takeover check cannot start from that request.

**What only the model suggested** (INV-04 on `POST /bookings`, INV-08 on two booking reads) ran and ended
*inconclusive*, so no ticket was filed.

So on an app our rules already know, this model found nothing extra and did no harm. It is one model and one run:
too little for a claim about model quality.

## 3. OWASP ZAP baseline on our own app

Measured on 2026-12-22, outside the agent, against our test app in its vulnerable mode, with
`ghcr.io/zaproxy/zaproxy:stable` (`zap-baseline.py -t http://127.0.0.1:8000 -J report.json -I`). The Preflight
column is from the same day, commit `73adabd`. Raw summary: `bench/results/zap_comparison.json`.

| Metric | Preflight (4 deploys) | OWASP ZAP baseline (no login) |
|---|---|---|
| Planted issues found | **27 / 28** | 0 / 28 |
| Alerts only ZAP raised | | **7** on headers and caching, plus 2 informational |
| Wall time | 96.2 s | 81.5 s |
| Requests to the target | 1,509 | 6 |

**Read this fairly.** It was ZAP's baseline scan with no API document and no login, so ZAP only saw the start
page. A tuned ZAP setup with a login would do better. ZAP also reports missing HTTP security headers, which
Preflight does not check. The two do different jobs: ZAP looks for generic web problems, Preflight for broken
business rules behind the login.
