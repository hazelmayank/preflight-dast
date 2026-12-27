"""What the live model clients share. Opt-in: every call goes through the gateway's LLM channel, which
refuses it unless the scope file of the run names the provider's host.

A prompt carries the inferred API map of the synthetic target; nothing else leaves the machine. Any
failure (refused, timed out, over the limit, cut short, not JSON) is an ``LLMError``, and the run goes on
with the team's rules. The kill switch is not a failure and is passed on.
"""

from __future__ import annotations

import json
import time
from typing import Any

from preflight.safety.gateway import Gateway, GatewayError, GatewayResponse
from preflight.safety.redaction import learn

from .base import LLMError

RETRY_AFTER_MAX_S = 30.0  # one retry when the provider asks for a wait of at most this


class LiveLLM:
    """One provider. A subclass builds the request and reads the reply."""

    name = ""
    mode = "live"
    url = ""

    def __init__(self, gateway: Gateway, api_key: str, model: str, max_tokens: int,
                 max_tokens_for: dict[str, int] | None = None):
        """``max_tokens_for``: a lower limit for the tasks named in it (a provider may count the limit, not
        the answer, against its tokens a minute)."""
        learn(api_key)  # masked from here on, wherever it might show up
        self._gw, self._key, self.model = gateway, api_key, model
        self._max, self._max_for = max_tokens, max_tokens_for or {}
        self._used: dict[str, str] = {}

    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _body(self, system: str, question: str, schema: dict[str, Any], most: int) -> dict[str, Any]:
        raise NotImplementedError

    def _read(self, data: dict[str, Any]) -> tuple[str, str, int, int]:
        """(text, why it stopped if it did not finish normally, tokens in, tokens out)"""
        raise NotImplementedError

    def complete_json(self, task: str, system: str, payload: dict[str, Any], schema: dict[str, Any],
                      ) -> dict[str, Any]:
        body = self._body(system, json.dumps(payload, separators=(",", ":")), schema,
                          self._max_for.get(task, self._max))
        resp = self._send(task, body)
        if resp.status == 429 and (wait := _retry_after(resp)) is not None:
            time.sleep(wait)
            resp = self._send(task, body)
        if resp.status != 200:
            raise LLMError(f"{self.name} answered HTTP {resp.status}")
        try:
            data = resp.json()
            text, stopped, tokens_in, tokens_out = self._read(data)
            if stopped:
                raise LLMError(f"{self.name} did not finish its answer ({stopped})")
            reply = json.loads(text)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise LLMError(f"{self.name} did not return the JSON asked for") from exc
        self._used = {"model": str(data.get("model") or self.model),
                      "tokens": f"{tokens_in} in, {tokens_out} out"}
        return reply

    def _send(self, task: str, body: dict[str, Any]) -> GatewayResponse:
        try:
            return self._gw.send("POST", self.url, channel="llm", actor="llm", purpose=task,
                                 headers=self._headers(), json_body=body)
        except GatewayError as exc:  # KillSwitchEngaged is not one: it stops the run as everywhere else
            raise LLMError(f"{self.name} could not be called: {type(exc).__name__}: {exc}"[:300]) from exc

    def provenance(self, task: str) -> dict[str, str]:
        return {"source": f"live call to {self.url.split('/')[2]}", "model": self.model, **self._used}


def _retry_after(resp: GatewayResponse) -> float | None:
    value = {k.lower(): v for k, v in resp.headers.items()}.get("retry-after", "")
    try:
        wait = float(value)
    except ValueError:
        return None
    return wait if 0 <= wait <= RETRY_AFTER_MAX_S else None
