"""Disposable synthetic accounts for the identity checks, and who may open which mailbox.

The file is configuration supplied by the test environment (``inputs.personas``). Every address has to be a
``.test`` address, so nothing here can ever name a real mailbox. Credentials stay in memory and out of
``repr``; the gateway learns and redacts them when they are used.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

Side = Literal["victim", "attacker"]


class PersonaError(ValueError):
    """The persona file is missing, malformed or names an address that is not synthetic."""


class PoolExhausted(RuntimeError):
    """Every disposable victim has been used in this run."""


def _synthetic(address: str) -> str:
    local, at, domain = address.rpartition("@")
    if not (at and local and domain.endswith(".test")) or address != address.strip().lower():
        raise ValueError("identity checks only use lower-case .test addresses")
    return address


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class Mailbox(_Strict):
    address: str
    key: str = Field(min_length=8, repr=False)

    _check = field_validator("address")(_synthetic)


class Victim(_Strict):
    """An account that owns nothing. Used in one trial, then never again."""

    name: str = Field(pattern=r"^victim-\d{2,4}$")
    email: str
    password: str = Field(min_length=8, repr=False)
    mailbox: Mailbox
    new_mailbox: Mailbox  # the address the victim moves to in the normal flow
    attacker_mailbox: Mailbox  # an address only the attacker can read

    _check = field_validator("email")(_synthetic)

    @model_validator(mode="after")
    def _own_mailbox(self) -> Victim:
        if self.mailbox.address != self.email:
            raise ValueError(f"{self.name}: the mailbox is not the account's own address")
        return self


class MailApi(_Strict):
    path: str = Field(pattern=r"^/[A-Za-z0-9_/-]+$")
    key_header: str = Field(pattern=r"^[a-z0-9-]+$")


class PersonaFile(_Strict):
    note: str = ""
    csrf_header: str = Field(pattern=r"^[a-z0-9-]+$")
    mailbox: MailApi
    attacker: Mailbox  # the attacker's own account and inbox
    victims: tuple[Victim, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _separate(self) -> PersonaFile:
        seen: set[str] = {self.attacker.address}
        for v in self.victims:
            for address in (v.mailbox.address, v.new_mailbox.address, v.attacker_mailbox.address):
                if address in seen:
                    raise ValueError(f"{v.name}: every mailbox must belong to exactly one persona")
                seen.add(address)
        return self


@dataclass
class IdentityBench:
    """The personas of one run. Victims are handed out once, so no trial can disturb another."""

    personas: PersonaFile
    _next: int = 0
    _read: set[str] = field(default_factory=set)  # ids of messages already used

    def lease(self) -> Victim:
        if self._next >= len(self.personas.victims):
            raise PoolExhausted("no unused victim account is left")
        self._next += 1
        return self.personas.victims[self._next - 1]

    @property
    def left(self) -> int:
        return len(self.personas.victims) - self._next

    def mailbox_key(self, side: Side, box: Mailbox, victim: Victim) -> str:
        """The key of ``box``, only for the persona that owns it: the attacker never reads a victim's mail."""
        mine = ((victim.mailbox, victim.new_mailbox) if side == "victim"
                else (self.personas.attacker, victim.attacker_mailbox))
        if box not in mine:
            raise PermissionError(f"the {side} may not read {box.address}")
        return box.key

    def first_time(self, message_id: str) -> bool:
        if message_id in self._read:
            return False
        self._read.add(message_id)
        return True


def load_personas(path: Path | str) -> IdentityBench:
    try:
        return IdentityBench(PersonaFile.model_validate(json.loads(Path(path).read_text(encoding="utf-8"))))
    except OSError as exc:
        raise PersonaError(f"cannot read the persona file {path}") from exc
    except ValidationError as exc:  # never repeat the input: it holds credentials
        err = exc.errors(include_input=False, include_url=False)[0]
        raise PersonaError(f"persona file: {'.'.join(map(str, err['loc']))}: {err['msg']}") from None
    except ValueError as exc:
        raise PersonaError("the persona file is not valid JSON") from exc
