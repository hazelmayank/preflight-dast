# Demo video script (about 5 minutes)

Every scene is tied to something you can see on the screen, not to a clock. Do one dry run before recording.

## Setup

- Recorder: OBS Studio (or Win+G), 1920x1080. Close other tabs and notifications.
- Browser on the whole screen at `http://127.0.0.1:8001`, zoom 90%. Keep the terminal ready behind it.
- Start the run, and open the page when the terminal prints `control room: http://127.0.0.1:8001`:
  ```bash
  python -m demo.run_demo --keep-alive --pace 1
  ```
  `--pace 1` makes the scripted reviewer wait one second per approval, so viewers can read the cards.
  Leave it out for a run of about 100 seconds. The page stays up after the run, so scenes 3 to 6 can be
  filmed calmly at the end.

## Scene 1: the problem (20 s)

**Show:** the title slide or the README.
**Say:** "Travel platforms ship code every day. One wrong change, and an agency reads another agency's bookings, a
refund is paid twice, or a stolen session becomes a stolen account. Scanners miss these, because they don't know
the business rules. Preflight does. It reacts to a deploy, tests the rules, and reports only what it can prove."

## Scene 2: a deploy lands (45 s)

**Show:** the **Live map**. The boxes light up as each part works, and the counts climb.
**Say:** "This is our own synthetic travel app, with two agencies, several roles and 28 planted issues. A deploy
lands. The agent has no API document. It learns the API from the front end, recorded traffic and logs, and builds a
map of 39 endpoints. This screen is the reference architecture from the problem statement, live."
**Point at:** **Needs a human**. "Risky requests such as pay, cancel and refund wait for a named person. In this
demo a script called demo-operator plays that person, and the screen says so."

## Scene 3: account takeover (70 s, the main scene)

**Show:** Live map, **Account takeover, step by step**.
**Say:** "Here is what matters most to a travel platform. We take a copied session of a test user. How it was
stolen is simulated. The rest is real: the agent changes the e-mail without a password, asks for a password reset,
gets it in the new mailbox, sets a new password, and signs in as the victim. Five steps, each with its own request
as proof, done twice with different users."
**Point at:** the line for the fixed version. "After the fix the agent tries the same chain again, and the screen
shows the step where it is stopped."
**Point at:** the three answers on top: *Can someone take over an account? Is money at risk? Can this release ship?*

## Scene 4: one finding from start to end (50 s)

**Show:** **Findings**, open the refund ticket (its id starts with `FIND-INV-01`).
**Say:** "A finding needs three things. The normal refund works. A refund of twice the amount also works, and it
should not. And it works again on a fresh booking. The ticket has the owner, the severity with its reasons, the
money at risk, the evidence with secrets masked, a script to reproduce it, and a suggested fix."

## Scene 5: the fix, and the bug that comes back (45 s)

**Show:** **Deployment timeline**, then **Retest**.
**Say:** "The developer ships a fix. The agent runs the stored proofs again and closes the tickets by itself, with
zero false positives on the clean build. The next deploy arrives through a signed webhook. A forged one is refused.
It adds two endpoints with new bugs, and both are caught within seconds. In the last deploy a refactor brings the
refund bug back. Its ticket reopens."

## Scene 6: inventory and safety (45 s)

**Show:** **API inventory**, then **Safety**.
**Say:** "Forgotten endpoints are listed with their last real traffic, owner and advice. This old booking API still
answers without a login. A new host appeared in DNS: it is listed for a person, and never touched."
**Say:** "Every request leaves through one gateway with a target list, a rate limit, approvals and a kill switch.
Requests outside the scope: zero. The log is a hash chain, so an edit is noticed."

## Scene 7: honest close (35 s)

**Show:** **Coverage by class**, then `docs/EXTERNAL_RUNS.md`.
**Say:** "On our own app we find 27 of 28 planted issues, with no false positives. We planted them ourselves, so that
is a regression score. So we also ran it on VAmPI, a public app we did not write. The whole loop worked there, and
it found 3 of the 9 listed flaws in its first run. Every class also lists what we do not cover. The rules run
without any AI model. A model may suggest more checks, but code decides, and people approve."

## Optional clip: the kill switch (15 s)

The demo itself presses the kill switch once, during `v1.3.0`: the Live map shows *paused* and the run then goes on.
To press it yourself, start with `--manual`.

## If something goes wrong

- **Ports busy:** stop the earlier run with Ctrl-C and start again.
- **The page cannot reach the server:** refresh after the terminal prints the control-room line.
- **An approval was denied by mistake:** stop and start again. `out/` is cleared on every run.
- **Never fake a shot.** If a live run fails, use the backup recording and say it is a recording.

## Claims to avoid

Do not say "blind test", "the AI found the bugs", "production ready" or "TBO data". The default demo replays one
recorded answer of a real model (`openai/gpt-oss-120b`, 27 December 2026), the reviewer is a script, and the app is
ours. Say "live AI" only while `--llm groq` or `--llm anthropic` is running.
