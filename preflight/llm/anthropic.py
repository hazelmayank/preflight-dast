"""Anthropic Messages API. The reply is held to the JSON schema with structured outputs."""

from __future__ import annotations

from typing import Any

from .live import LiveLLM


class AnthropicLLM(LiveLLM):
    name = "anthropic"
    url = "https://api.anthropic.com/v1/messages"

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self._key, "anthropic-version": "2023-06-01"}

    def _body(self, system: str, question: str, schema: dict[str, Any], most: int) -> dict[str, Any]:
        return {"model": self.model, "max_tokens": most, "system": system,
                "messages": [{"role": "user", "content": question}],
                "output_config": {"format": {"type": "json_schema", "schema": schema}}}

    def _read(self, data: dict[str, Any]) -> tuple[str, str, int, int]:
        text = "".join(b["text"] for b in data["content"] if b["type"] == "text")  # not the thinking blocks
        stop, used = data["stop_reason"], data["usage"]
        return text, "" if stop == "end_turn" else str(stop), used["input_tokens"], used["output_tokens"]
