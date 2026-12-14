"""A free-tier API that speaks the OpenAI chat format (phase S8, task S8.1; build.md Phase 8 step 6).

Many providers with a free tier (Groq, OpenRouter, Mistral, Google's OpenAI-compatible endpoint, a local vLLM)
accept `POST {base_url}/chat/completions`. This provider works with any of them. Check the provider's current
free-tier limits and terms before a run; the rest of the project does not depend on one.

    provider = OpenAICompatibleProvider(
        base_url="https://api.groq.com/openai/v1", model="llama-3.1-8b-instant", api_key_env="GROQ_API_KEY"
    )

The key is read from the environment variable that `api_key_env` names, when a call is made. It is sent only
in the `Authorization` header, and it appears in no error message and no log. `json_mode="schema"` sends the
JSON Schema (`response_format: json_schema`); `json_mode="object"` asks for any JSON object, for endpoints
that refuse the schema form, and then the agent's own validation does the checking.
"""

import os
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pathtrace.agent.providers.base import (
    ProviderError,
    Timed,
    Usage,
    UsageLog,
    parse_json_object,
    post_json,
)


class OpenAICompatibleProvider:
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key_env: str,
        *,
        json_mode: Literal["schema", "object"] = "schema",
        timeout: float = 120.0,
        transport: Any = post_json,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key_env = api_key_env
        self.json_mode = json_mode
        self.timeout = timeout
        self._post = transport
        self.usage_log = UsageLog()
        self.last_usage: Usage | None = None

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        key = os.environ.get(self.api_key_env)
        if not key:
            raise ProviderError(f"set the environment variable {self.api_key_env} to the API key")
        response_format: dict[str, Any] = (
            {"type": "json_object"}
            if self.json_mode == "object"
            else {
                "type": "json_schema",
                "json_schema": {"name": schema.get("title", "answer"), "schema": dict(schema)},
            }
        )
        payload = {
            "model": self.model,
            "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
            "temperature": 0,
            "response_format": response_format,
        }
        with Timed() as clock:
            reply = self._post(
                f"{self.base_url}/chat/completions", payload, {"Authorization": f"Bearer {key}"}, self.timeout
            )
        usage_block = reply.get("usage")
        usage_block = usage_block if isinstance(usage_block, Mapping) else {}
        usage = Usage(
            _count(usage_block.get("prompt_tokens")),
            _count(usage_block.get("completion_tokens")),
            clock.seconds,
        )
        self.last_usage = usage
        self.usage_log.add(usage)
        choices = reply.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        message = first.get("message") if isinstance(first, Mapping) else None
        content = message.get("content") if isinstance(message, Mapping) else None
        if content is None:
            raise ProviderError("the reply has no message")
        return parse_json_object(content)


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
