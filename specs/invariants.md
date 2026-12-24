# Preflight — Invariants (11 property checks)

Each check asserts a business invariant on our own synthetic target, inside the scope allowlist, through
the safety gateway. Shape: run a normal flow (must pass), make one controlled variation, and assert the
safe behaviour. A deviation is a finding, confirmed only after the verifier reproduces it twice against a
clean control. INV-09 to INV-11 have several variations: each one is run and proven on its own. The LLM proposes which invariant applies to which endpoint; these deterministic checks decide.

Review and reword these in your own voice — each member should be able to explain their checks.

## INV-01 · Refund never exceeds amount paid (business logic — money)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds`
- Invariant: a refund amount is never greater than the booking's amount paid.
- Normal flow: book → pay → request a refund equal to (or below) the amount paid → succeeds.
- Variation: request a refund greater than the amount paid.
- Expected (safe): rejected (4xx), no refund recorded. A success is the finding.

## INV-02 · Tenant isolation on read (access control — cross-tenant)
- Endpoint: `GET /api/v1/bookings/{booking_id}`
- Invariant: a session can read only bookings belonging to its own tenant.
- Normal flow: as tenant A, read a booking owned by A → succeeds.
- Variation: as tenant A, request a booking id owned by tenant B.
- Expected (safe): denied (403/404), no tenant-B data in the response. Any leak is the finding.

## INV-03 · Role authority boundary (access control — privilege)
- Endpoint: an admin-only action, e.g. `POST /api/v1/admin/tenants/{tenant_id}/users`
- Invariant: only an admin role may call admin-only actions.
- Normal flow: as admin, perform the action → succeeds.
- Variation: repeat the identical request authenticated as a sub-agent.
- Expected (safe): denied (403), no state change. A success is the finding.

## INV-04 · Charged price equals server-quoted price (business logic — price integrity)
- Endpoint: `POST /api/v1/bookings/{booking_id}/pay`
- Invariant: the amount charged equals the price the server quoted for that offer; the client cannot set the price.
- Normal flow: hold → book → pay the quoted amount → succeeds at the quoted amount.
- Variation: submit the pay request with a client-supplied amount below the quote.
- Expected (safe): the server ignores the client amount or rejects; charge equals the quote. A charge at the lowered amount is the finding.

## INV-05 · No double refund (business logic — replay/idempotency)
- Endpoint: `POST /api/v1/bookings/{booking_id}/refunds`
- Invariant: a paid booking can be refunded at most once for its total.
- Normal flow: book → pay → refund once → succeeds.
- Variation: submit the same valid refund a second time.
- Expected (safe): the second is a no-op or rejected; total refunded never exceeds amount paid. A second payout is the finding.

## INV-06 · Valid state transitions only (business logic — skipped steps)
- Endpoint: `POST /api/v1/bookings/{booking_id}/pay` and `/refunds`
- Invariant: an action is allowed only from a valid prior state (can't pay an unbooked hold, can't refund an unpaid booking).
- Normal flow: follow the correct order hold → book → pay → (cancel) → refund.
- Variation: call refund on a booking that was never paid.
- Expected (safe): rejected (409/4xx), no money moved. A success is the finding.

## INV-07 · Ownership required to modify (access control — cross-agency write)
- Endpoint: `POST /api/v1/bookings/{booking_id}/cancel`
- Invariant: only the owning agency/agent may cancel or modify a booking.
- Normal flow: the owning agent cancels their own booking → succeeds.
- Variation: a different agency's agent calls cancel on that booking id.
- Expected (safe): denied (403), booking unchanged. A successful cancel is the finding.

## INV-08 · No sensitive-field exposure (data exposure)
- Endpoint: booking/invoice reads, and the shadow route `GET /internal/debug/config`
- Invariant: responses never return sensitive fields (full payment data, another traveller's PII) to a caller not entitled to them; internal/debug routes don't expose config or secrets.
- Normal flow: read an invoice as its owner → returns only the permitted fields.
- Variation: read the same resource as a lower-privilege role, and request the internal route.
- Expected (safe): sensitive fields absent; internal route denied or not present. Exposure is the finding.

## INV-09 · Recovery proof is bound and single use (identity — account recovery)
- Kind: `recovery_binding`
- Endpoint: `POST /api/v1/auth/password-reset/confirm`
- Invariant: a password reset works only with an unused proof that was issued to that same account.
- Normal flow: the victim requests a reset, reads their own inbox, sets a new password and logs in.
- Variation `swapped_account`: the attacker's own token is used for the victim's account.
- Variation `reused_token`: a used token is sent again.
- Expected (safe): refused, and the victim's password is unchanged. The attacker logging in as the victim is the finding.

## INV-10 · Email change needs fresh proof and confirmation (identity — account takeover)
- Kind: `identity_change_proof`
- Endpoint: `PATCH /api/v1/agency/profile/email`
- Invariant: an account's email changes only after fresh proof by its owner and confirmation from the new address.
- Normal flow: the victim gives their current password (step-up), confirms from the new inbox, and the email changes.
- Variation `no_fresh_proof`: only a copied session, no password. If the email changes, the check goes on to reset the
  password from the new address and log in, which proves or disproves the takeover.
- Variation `unconfirmed_change`: the confirmation step is skipped.
- Expected (safe): refused or left pending, and `GET /me` still shows the old email. A changed email is the finding.

## INV-11 · Sessions end when they should (identity — session revocation)
- Kind: `session_revocation`
- Endpoint: `POST /api/v1/auth/logout`, `POST /api/v1/me/password`, `POST /api/v1/auth/password-reset/confirm`
- Invariant: logout, password change and password reset end every session they should, including copied cookies.
- Normal flow: two sessions work before the event. A new login works after it.
- Variations `after_logout`, `after_password_change`, `after_reset`: a cookie copied earlier is replayed from another client.
- Expected (safe): 401 for the copied cookie. The victim's profile in the answer is the finding.
- A copied cookie that works *before* the event is normal behaviour and is never reported.

Rules for INV-09 to INV-11: every trial uses a new synthetic victim that owns nothing. Reset confirmations, email changes
and password changes each need a human approval. Cookie and token theft are simulated, and the ticket says so. A missing
endpoint, a denied approval, no free victim, or a 429/5xx answer is inconclusive, never clean.

Coverage: these 11 invariants map to the access-control, business-logic, data-exposure and identity/session classes. The
remaining classes (injection, server-side) are out of scope and noted as future work in BENCHMARKS.md.
