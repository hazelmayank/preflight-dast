"""INV-09 to INV-11: account recovery, email change and session revocation.

Each variation is a fixed multi-step attack on a fresh synthetic victim. The normal flow runs first on that
victim; the attack follows; then the account itself is asked what happened (a login, ``GET whoami``). An HTTP
200 alone is never a violation and a refusal alone is never *clean*: the check confirms the account's state.

Anything that stops the script early (a missing endpoint, no free victim, a denied approval, 429 or 5xx)
raises ``Inconclusive``. Cookie and token theft are simulated: the test copies a credential it already holds,
and the ticket says so.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

from preflight.discovery.invariant_schema import ENDPOINT_ROLES, VARIATIONS, CheckPlan
from preflight.identity.personas import Mailbox, PoolExhausted, Side, Victim

from .client import Exchange, Inconclusive
from .oracle import CheckContext, CheckResult

REFUSED = frozenset({400, 401, 403, 404, 409, 410, 422})
# The meaning of a recorded request field, so no field name of the target is assumed.
_ACCOUNT, _TOKEN = r"e-?mail|user(name)?|login", r"(.*_)?(token|code)"
_NEW_PW, _OLD_PW, _NEW_EMAIL = r"(new_?)?password", r"(current|old)_?password", r"(new_?)?e-?mail"

SIMULATED = {
    "swapped_account": "Nothing was stolen: the attacker used a reset token from the attacker's own inbox.",
    "reused_token": "Reading a used token from an old email or a log was simulated: the test reused a token "
                    "it had already spent.",
    "no_fresh_proof": "Session theft was simulated: the test copied the victim's session cookie and CSRF "
                      "token. How they could be stolen was not tested.",
    "unconfirmed_change": "Nothing was stolen: the account owner's own change was left unconfirmed.",
    "after_logout": "Cookie theft was simulated: the test copied the cookie while the session was valid. "
                    "How it could be stolen was not tested.",
}
SIMULATED["after_password_change"] = SIMULATED["after_reset"] = SIMULATED["after_logout"]


@dataclass
class Session:
    token: str = field(repr=False)
    csrf: str = field(repr=False)
    cookie: str = field(repr=False)  # "name=value", as a browser would send it


class Script:
    """One trial: one leased victim, two personas, and every exchange kept as evidence."""

    def __init__(self, ctx: CheckContext, plan: CheckPlan):
        if ctx.identity is None:
            raise Inconclusive("no synthetic identity personas are configured")
        self.ctx, self.plan, self.bench = ctx, plan, ctx.identity
        self.variation = ctx.trial.variation
        if self.variation not in VARIATIONS[plan.check]:
            raise Inconclusive(f"{plan.check} has no variation {self.variation!r}")
        self.log: list[Exchange] = []
        self.role("whoami")  # every verdict depends on it, so fail before a victim is spent
        self.victim: Victim
        self.session = self._lease()
        self.password = self.victim.password
        self.uid, self.email = self.whoami(self.session, "victim")

    # -- plumbing ------------------------------------------------------------------------------
    def role(self, name: str) -> tuple[str, str]:
        """(method, path) of the endpoint that plays ``name`` in the confirmed plan."""
        path = self.plan.params.get(name)
        if not isinstance(path, str):
            raise Inconclusive(f"the plan names no {name} endpoint, so {self.variation} cannot run")
        return ENDPOINT_ROLES[name], path

    def field(self, endpoint: tuple[str, str], pattern: str) -> str:
        """The recorded body field of ``endpoint`` with that meaning."""
        for e in self.ctx.amap["endpoints"]:
            if (e["method"], e["path"]) == endpoint:
                for name in e["body_fields"]:
                    if re.fullmatch(pattern, name, re.IGNORECASE):
                        return name
        raise Inconclusive(f"recorded traffic for {' '.join(endpoint)} shows no field like {pattern}")

    def call(self, side: Side, endpoint: tuple[str, str], label: str, *, json=None,
             session: Session | None = None, copied: Session | None = None, **kw) -> Exchange:
        """``session`` is the caller's own (bearer); ``copied`` is sent as a cookie from another client."""
        headers = dict(kw.pop("headers", {}))
        if copied and endpoint[0] != "GET":
            headers[self.bench.personas.csrf_header] = copied.csrf
        who = self.victim.name if side == "victim" else side
        ex = self.ctx.client.call(
            *endpoint, json=json, token=session.token if session else None, headers=headers,
            cookie=copied.cookie if copied else None, label=label, actor=who,
            purpose=f"{self.plan.invariant_id} {self.variation}, trial {self.ctx.trial.number}: {label}",
            **kw)
        if ex.status == 429 or ex.status >= 500:
            raise Inconclusive(f"{label}: HTTP {ex.status} says nothing about the rule")
        self.log.append(ex)
        return ex

    def take(self) -> list[Exchange]:
        """The evidence since the last call."""
        done, self.log = self.log, []
        return done

    # -- what a person does ----------------------------------------------------------------------
    def _lease(self) -> Session:
        """Take a fresh victim and log in as them."""
        while True:
            try:
                victim = self.victim = self.bench.lease()
            except PoolExhausted as exc:
                raise Inconclusive(str(exc)) from exc
            ex, session = self.login("victim", victim.email, victim.password, f"{victim.name} logs in")
            if session:
                return session
            if ex.status != 401:
                raise Inconclusive(f"cannot log in as {victim.name}: HTTP {ex.status}")
            self.take()  # spent by an earlier run against this target: try the next one

    def login(self, side: Side, email: str, password: str, label: str) -> tuple[Exchange, Session | None]:
        ex = self.call(side, ("POST", self.ctx.login_path), label,
                       json={"email": email, "password": password})
        data = ex.json()
        if not ex.ok or not isinstance(data, dict) or not data.get("token"):
            return ex, None
        cookie = ex.headers.get("set-cookie", "").split(";", 1)[0].strip()
        if "=" not in cookie:
            raise Inconclusive("the login sets no session cookie, so there is no cookie to copy")
        return ex, Session(data["token"], str(data.get("csrf_token") or ""), cookie)

    def own_login(self, label: str) -> Session:
        ex, session = self.login("victim", self.email, self.password, label)
        if session is None:
            raise Inconclusive(f"{label}: HTTP {ex.status}")
        return session

    def whoami(self, session: Session, side: Side, label: str = "read own profile") -> tuple[str, str]:
        ex = self.call(side, self.role("whoami"), label, session=session)
        return self._identity(ex)

    @staticmethod
    def _identity(ex: Exchange) -> tuple[str, str]:
        data = ex.json()
        if not ex.ok or not isinstance(data, dict) or not data.get("id") or not data.get("email"):
            raise Inconclusive(f"{ex.label}: no account id and email in the answer (HTTP {ex.status})")
        return str(data["id"]), str(data["email"])

    def mail_token(self, side: Side, box: Mailbox) -> str:
        """The one-time token of the newest unread message in a mailbox this persona owns."""
        api, key = self.bench.personas.mailbox, self.bench.mailbox_key(side, box, self.victim)
        ex = self.call(side, ("GET", api.path), f"{side} reads their own inbox {box.address}",
                       params={"address": box.address}, headers={api.key_header: key})
        messages = (ex.json() or {}).get("messages") if ex.ok else None
        token = next((m["token"] for m in messages or []
                      if m.get("token") and self.bench.first_time(str(m.get("id")))), None)
        if not token:
            raise Inconclusive(f"no new message with a token arrived at {box.address}")
        return token

    def request_reset(self, side: Side, box: Mailbox) -> str:
        endpoint = self.role("reset_request")
        ex = self.call(side, endpoint, f"{side} requests a reset for {box.address}",
                       json={self.field(endpoint, _ACCOUNT): box.address})
        if not ex.ok:
            raise Inconclusive(f"a reset could not be requested: HTTP {ex.status}")
        return self.mail_token(side, box)

    def confirm_reset(self, side: Side, endpoint: tuple[str, str], token: str, password: str, label: str,
                      extra: dict[str, str] | None = None) -> Exchange:
        return self.call(side, endpoint, label, json={
            self.field(endpoint, _TOKEN): token, self.field(endpoint, _NEW_PW): password, **(extra or {})})

    def opens_victim(self, password: str, label: str, email: str | None = None) -> bool:
        """Takeover proof: the attacker logs in, and the attacker's own session is the victim's account."""
        _, session = self.login("attacker", email or self.email, password, label)
        if session is None:
            return False
        uid, _ = self.whoami(session, "attacker", "attacker's session: whose account is it?")
        return uid == self.uid

    def own_password_works(self, label: str = "the victim's own password still works") -> bool:
        ex, session = self.login("victim", self.email, self.password, label)
        return session is not None and self.whoami(session, "victim")[0] == self.uid

    def result(self, violated: bool, control_ok: bool | None, control: list[Exchange],
               key: Exchange | None = None, takeover: bool = False, **impact) -> CheckResult:
        return CheckResult(self.plan.invariant_id, violated, control_ok, self.take(), control=control,
                           impact=impact, variation=self.variation, takeover=takeover, key=key,
                           simulated=SIMULATED[self.variation])


def _password() -> str:
    return "Pf-" + secrets.token_hex(12) + "!"


def _not_ok(s: Script, with_control: bool) -> CheckResult:
    """The normal flow failed. The first trial reports it; in the second there is nothing to reproduce."""
    if not with_control:
        raise Inconclusive("the normal flow did not work in the second trial")
    return s.result(False, False, s.take())


# -- INV-09 a reset works only with an unused proof issued to that account ------------------------
def inv09_recovery_binding(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    s = Script(ctx, plan)
    confirm, control_ok, control, used = (plan.method, plan.endpoint), None, [], ""
    if with_control or s.variation == "reused_token":  # normal: reset with the token from the own inbox
        used = s.request_reset("victim", s.victim.mailbox)
        new = _password()
        ex = s.confirm_reset("victim", confirm, used, new, "normal: the victim resets their own password")
        if ex.ok:
            s.password = new
        control_ok = ex.ok and s.own_password_works("normal: the victim logs in with the new password")
        if not control_ok:
            return _not_ok(s, with_control)
        control = s.take()
    s.take()

    chosen = _password()
    if s.variation == "swapped_account":
        token = s.request_reset("attacker", s.bench.personas.attacker)
        account = s.field(s.role("reset_request"), _ACCOUNT)
        key = s.confirm_reset("attacker", confirm, token, chosen,
                              "variation: the attacker's own token is used for the victim's account",
                              {account: s.email})
    else:
        key = s.confirm_reset("attacker", confirm, used, chosen,
                              "variation: an already used token is sent again")
    if key.ok and s.opens_victim(chosen, "the attacker logs in as the victim"):
        return s.result(True, control_ok, control, key, takeover=True)
    if not (key.ok or key.status in REFUSED) or not s.own_password_works():
        raise Inconclusive(f"the reset answered HTTP {key.status} and the victim's password no longer works")
    return s.result(False, control_ok, control, key)


# -- INV-10 an email changes only after fresh proof and confirmation from the new address ---------
def inv10_identity_change(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    s = Script(ctx, plan)
    change, control_ok, control = (plan.method, plan.endpoint), None, []
    field_name = s.field(change, _NEW_EMAIL)
    confirm = s.role("email_confirm")
    s.role("step_up")

    def proven_session() -> Session:
        endpoint = s.role("step_up")
        ex = s.call("victim", endpoint, "the victim proves who they are with the current password",
                    session=s.session, json={s.field(endpoint, _NEW_PW): s.password})
        data = ex.json() or {}
        if not ex.ok:
            raise Inconclusive(f"the owner could not give fresh proof: HTTP {ex.status}")
        return Session(data.get("token") or s.session.token, data.get("csrf_token") or s.session.csrf,
                       s.session.cookie)

    def confirm_from(side: Side, box: Mailbox) -> Exchange:
        return s.call(side, confirm, f"{side} confirms from {box.address}",
                      json={s.field(confirm, _TOKEN): s.mail_token(side, box)})

    if with_control:  # normal: fresh proof, change, confirmation from the new inbox
        s.session, box = proven_session(), s.victim.new_mailbox
        ex = s.call("victim", change, "normal: the victim changes the email after fresh proof",
                    session=s.session, json={field_name: box.address})
        if ex.ok and s.whoami(s.session, "victim")[1] != box.address:
            confirm_from("victim", box)
        s.email = s.whoami(s.session, "victim", "normal: the profile shows the new email")[1]
        control_ok = ex.ok and s.email == box.address
        if not control_ok:
            return _not_ok(s, with_control)
        control = s.take()
    before, target = s.email, s.victim.attacker_mailbox
    s.session = s.own_login("the victim logs in again")  # this session has given no fresh proof
    s.take()

    if s.variation == "no_fresh_proof":
        key = s.call("attacker", change, "variation: a copied session changes the email with no password",
                     copied=s.session, json={field_name: target.address})
        if key.ok and s.whoami(s.session, "victim", "which email does the account have now?")[1] == before:
            confirm_from("attacker", target)  # only the confirmation is left, and it is the attacker's inbox
    else:
        s.session = proven_session()
        key = s.call("victim", change, "variation: the new address is never confirmed",
                     session=s.session, json={field_name: target.address})
    now = s.whoami(s.session, "victim", "which email does the account have now?")[1]
    if now not in (before, target.address) or not (key.ok or key.status in REFUSED):
        raise Inconclusive(f"the email change answered HTTP {key.status} and left an unexpected address")
    if now == before:
        return s.result(False, control_ok, control, key)

    note, takeover = "", False
    if s.variation == "no_fresh_proof":  # what the changed address is worth: a reset goes to the attacker
        try:
            chosen = _password()
            ex = s.confirm_reset("attacker", s.role("reset_confirm"), s.request_reset("attacker", target),
                                 chosen, "the attacker resets the victim's password from the new inbox")
            takeover = ex.ok and s.opens_victim(chosen, "the attacker logs in as the victim", target.address)
        except Inconclusive as exc:  # the broken rule is already proven; only the takeover is not
            note = str(exc)
    res = s.result(True, control_ok, control, key, takeover=takeover)
    res.note = note
    return res


# -- INV-11 logout, password change and reset end the sessions they should --------------------------
def inv11_session_revocation(ctx: CheckContext, plan: CheckPlan, with_control: bool) -> CheckResult:
    s = Script(ctx, plan)
    copied, other = s.session, s.own_login("the victim logs in on a second device")

    def replay(label: str) -> Exchange:
        return s.call("attacker", s.role("whoami"), label, copied=copied)

    before = [s._identity(replay("normal: the cookie works while the session is valid"))[0],
              s.whoami(other, "victim", "normal: the second session works too")[0]]
    new = _password()
    if s.variation == "after_logout":
        event = s.call("victim", (plan.method, plan.endpoint), "normal: the victim logs out", session=copied)
    elif s.variation == "after_password_change":
        endpoint = s.role("password_change")
        event = s.call("victim", endpoint, "normal: the victim changes their password on the second device",
                       session=other, json={s.field(endpoint, _OLD_PW): s.password,
                                            s.field(endpoint, _NEW_PW): new})
    else:
        token = s.request_reset("victim", s.victim.mailbox)
        event = s.confirm_reset("victim", s.role("reset_confirm"), token, new,
                                "normal: the victim resets their password")
    if event.ok and s.variation != "after_logout":
        s.password = new
    ok = (event.ok and before == [s.uid, s.uid]
          and s.own_password_works("normal: a new login works afterwards"))
    if not ok:
        return _not_ok(s, with_control)
    control = s.take()

    key = replay(f"variation: the copied cookie is sent from another client {s.variation.replace('_', ' ')}")
    if key.status in REFUSED:
        return s.result(False, True if with_control else None, control, key)
    if s._identity(key)[0] != s.uid:
        raise Inconclusive("the copied cookie opened a different account")
    return s.result(True, True if with_control else None, control, key, persistent_access=True)
