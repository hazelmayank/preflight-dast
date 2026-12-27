"""How the app under test signs people in, names an owner and states its version.

Everything here is configuration (``profile:`` in the run config), never code. The defaults describe the
synthetic travel API. Another app needs only the names that differ, not a specification of its routes.
A field is a dotted path into a JSON body: ``user.tenant_id``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def dig(obj: Any, dotted: str) -> Any:
    """The value at a dotted path, or None when a part is missing or the path is empty."""
    if not dotted:
        return None
    for part in dotted.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


@dataclass(frozen=True)
class Who:
    """What the target says about a signed-in account. ``None`` where it does not say."""

    user_id: Any = None
    tenant_id: Any = None
    role: str | None = None
    name: str = ""


@dataclass(frozen=True)
class TargetProfile:
    login_path: str = "/api/v1/auth/login"
    user_field: str = "email"  # in the login request; the account's "email" credential goes here
    password_field: str = "password"
    token_field: str = "token"  # in the login response
    # A GET that says who is signed in, for an app whose login answers with a token and nothing else. The
    # four fields below are read from its response instead of the login's.
    identity_path: str = ""
    user_id_field: str = "user.id"
    tenant_field: str = "user.tenant_id"  # who owns this account's data: a tenant, or the user
    role_field: str = "user.role"  # empty: the target does not say, the role in the run config counts
    name_field: str = "user.name"
    owner_field: str = "tenant_id"  # on a record: whose it is, comparable with tenant_field
    version_path: str = "/_version"  # empty: no version endpoint, a change of the start page is a deploy
    version_field: str = "version"

    def is_login(self, path: str) -> bool:
        """``path`` is the login, also under another prefix or API version."""
        return path.endswith("/" + "/".join(self.login_path.strip("/").split("/")[-2:]))

    def credentials(self, user: str, password: str) -> dict[str, str]:
        return {self.user_field: user, self.password_field: password}

    def token(self, answer: Any) -> str:
        value = dig(answer, self.token_field)
        return value if isinstance(value, str) else ""

    def who(self, answer: Any) -> Who:
        role, name = dig(answer, self.role_field), dig(answer, self.name_field)
        return Who(dig(answer, self.user_id_field), dig(answer, self.tenant_field),
                   role if isinstance(role, str) else None, str(name or ""))


DEFAULT_PROFILE = TargetProfile()
