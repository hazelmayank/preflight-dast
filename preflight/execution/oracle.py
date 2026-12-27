"""The oracle interface shared by all 8 property checks.

An oracle runs one normal flow plus one controlled variation through the gateway and reports
whether the invariant held. Oracles never declare findings; the verifier does that after 2x
reproduction and a passing control.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from preflight.recon.api_map import path_params
from preflight.recon.profile import DEFAULT_PROFILE, TargetProfile

from .client import ApiClient, Exchange, Inconclusive
from .flow import Flow, Request
from .personas import PersonaPool


@dataclass
class Account:
    name: str
    tenant: str  # label, e.g. "acme"
    role: str
    email: str
    password: str = field(repr=False)  # from the vault; never printed


@dataclass
class Login:
    token: str
    user_id: str
    tenant_id: str
    role: str
    name: str = ""


@dataclass
class CheckResult:
    invariant_id: str
    violated: bool  # the variation produced the unsafe behaviour
    control_ok: bool | None  # normal flow behaved correctly (None: not evaluated this trial)
    proof: list[Exchange] = field(default_factory=list)  # minimal reproduction
    note: str = ""
    impact: dict[str, Any] = field(default_factory=dict)
    control: list[Exchange] = field(default_factory=list)  # evidence the normal flow behaved


@dataclass
class CheckContext:
    client: ApiClient
    flow: Flow
    accounts: list[Account]
    amap: dict[str, Any]
    profile: TargetProfile = DEFAULT_PROFILE
    version: str = ""  # the deploy under test: part of every plan approval's id
    personas: PersonaPool = field(default_factory=PersonaPool)  # identity-test accounts, one pool per run
    _logins: dict[str, Login] = field(default_factory=dict)
    _issued: dict[str, str] = field(default_factory=dict)  # every token this context got -> account name
    _valid_401: set[tuple[str, str, str]] = field(default_factory=set)  # (account, method, path)

    def login(self, acct: Account, *, fresh: bool = False) -> Login:
        if fresh:
            self._logins.pop(acct.name, None)
        if acct.name not in self._logins:
            ex = self.client.call("POST", self.profile.login_path,
                                  json=self.profile.credentials(acct.email, acct.password),
                                  label=f"login {acct.name}", actor=acct.name)
            data = ex.json()
            token = self.profile.token(data)
            if not ex.ok or not token:
                raise Inconclusive(f"cannot log in as {acct.name}: HTTP {ex.status}")
            who = self.profile.who(signed_in_as(self.client, self.profile, data, token, acct.name))
            role = who.role or ("" if self.profile.role_field else acct.role)
            if who.user_id is None or who.tenant_id is None or not role:
                raise Inconclusive(f"login as {acct.name} returned no user id, tenant and role")
            self._logins[acct.name] = Login(token, who.user_id, who.tenant_id, role, who.name)
            self._issued[token] = acct.name
        return self._logins[acct.name]

    def call(self, method: str, path: str, *, token: str | None = None, actor: str = "",
             **kw: Any) -> Exchange:
        """``client.call``, retried once when a token this context logged in with gets a 401.

        Logins are cached for the whole cycle, but sessions expire (an hour on the target) and a
        redeploy can drop them. So a 401 for one of our tokens means: log in once more (unless a newer
        token for that account already exists) and retry once. Our tokens are the ones this context
        logged in with and the setup logins the flow reuses across checks. A 401 for any other token, or
        none at all, is the answer, and so is a 401 to the fresh token: that pair is then remembered, so
        an endpoint that refuses valid tokens costs one extra login, not one per call."""
        ex = self.client.call(method, path, token=token, actor=actor, **kw)
        if ex.status != 401 or not token:
            return ex
        if (name := self._issued.get(token)) is None:
            setup = self.flow.session_of(token) if self.flow is not None else None
            if setup is None or (setup, method, path) in self._valid_401:
                return ex
            retry = self.client.call(method, path, token=self.flow.renew(token), actor=actor, **kw)
            if retry.status == 401:
                self._valid_401.add((setup, method, path))
            return retry
        if (name, method, path) in self._valid_401:
            return ex
        current = self._logins.get(name)
        if current is None or current.token == token:  # the newest token was refused
            current = self.login(next(a for a in self.accounts if a.name == name), fresh=True)
        retry = self.client.call(method, path, token=current.token, actor=actor, **kw)
        if retry.status == 401:
            self._valid_401.add((name, method, path))
        return retry

    def account(self, role: str, *, tenant: str | None = None, not_tenant_id: str | None = None,
                tenant_id: str | None = None) -> Account:
        for a in self.accounts:
            if a.role != role or (tenant and a.tenant != tenant):
                continue
            tid = self.login(a).tenant_id
            if (not_tenant_id and tid == not_tenant_id) or (tenant_id and tid != tenant_id):
                continue
            return a
        raise Inconclusive(f"no test account with role {role} matching the request")

    def member(self, tenant: str) -> Account:
        """An account that belongs to ``tenant`` and to no other: its agent, or whoever it has."""
        mine = [a for a in self.accounts if a.tenant == tenant]
        if not mine:
            raise Inconclusive(f"no test account in {tenant}")
        return next((a for a in mine if a.role == "agent"), mine[0])

    def tenants(self) -> list[str]:
        seen: list[str] = []
        for a in self.accounts:
            if a.tenant not in seen:
                seen.append(a.tenant)
        return seen

    def examples(self, template: str, limit: int = 8) -> list[str]:
        out: list[str] = []
        for e in self.amap["endpoints"]:
            if e["path"] == template:
                for vals in e["examples"].values():
                    out += [v for v in vals if v not in out]
        # A new endpoint has few ids of its own (one log line, or none when only the bundle calls it): add
        # ids recorded for the same parameter elsewhere, so each tenant can still be represented.
        if len(out) < limit:
            names = set(path_params(template))
            for e in self.amap["endpoints"]:
                for name, vals in e["examples"].items():
                    if name in names:
                        out += [v for v in vals if v not in out]
        return out[:limit]

    def send(self, req: Request, label: str, token: str | None = None, actor: str = ""):
        return self.call(req.method, req.path, token=token or req.token, json=req.body,
                         label=label, actor=actor or req.session or "")


def signed_in_as(client: ApiClient, profile: TargetProfile, login: Any, token: str, actor: str,
                 purpose: str = "") -> Any:
    """The JSON that says who an account is: the login's own answer, or the identity endpoint's."""
    if not profile.identity_path:
        return login
    ex = client.call("GET", profile.identity_path, token=token, label=f"who is {actor}", actor=actor,
                     purpose=purpose)
    return ex.json() if ex.ok else None


def fill(template: str, **params: str) -> str:
    return re.sub(r"\{([^}]+)\}", lambda m: params.get(m.group(1), m.group(0)), template)


def first_param(template: str) -> str:
    m = re.search(r"\{([^}]+)\}", template)
    if not m:
        raise Inconclusive(f"{template} has no path parameter")
    return m.group(1)
