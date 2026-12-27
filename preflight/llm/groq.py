"""Groq's OpenAI-compatible chat API (it has a free plan). The reply is held to the JSON schema."""

from __future__ import annotations

from typing import Any

from .live import LiveLLM


class GroqLLM(LiveLLM):
    name = "groq"
    url = "https://api.groq.com/openai/v1/chat/completions"

    def _headers(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self._key}"}

    def _body(self, system: str, question: str, schema: dict[str, Any], most: int) -> dict[str, Any]:
        return {"model": self.model, "max_completion_tokens": most, "temperature": 0,
                "reasoning_effort": "low",
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": question}],
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "reply", "strict": True, "schema": schema}}}

    def _read(self, data: dict[str, Any]) -> tuple[str, str, int, int]:
        choice, used = data["choices"][0], data["usage"]
        stop = choice["finish_reason"]
        return (choice["message"]["content"], "" if stop == "stop" else str(stop),
                used["prompt_tokens"], used["completion_tokens"])
