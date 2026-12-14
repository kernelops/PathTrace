"""A local model through Ollama (phase S8, task S8.1; build.md Phase 8 step 6).

Ollama runs on the machine, so nothing leaves it. The call is `POST /api/chat` with `stream: false`, the JSON
Schema in `format` (Ollama's structured outputs) and a temperature of 0 so a rerun gives the same answer
where the model allows it. A 7 to 8 billion parameter instruct model is enough for the patch language.

    provider = OllamaProvider(model="llama3.1:8b")        # http://localhost:11434 by default
"""

from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.agent.providers.base import (
    ProviderError,
    Timed,
    Usage,
    UsageLog,
    parse_json_object,
    post_json,
)

DEFAULT_HOST = "http://localhost:11434"


class OllamaProvider:
    def __init__(
        self,
        model: str,
        host: str = DEFAULT_HOST,
        *,
        timeout: float = 300.0,
        transport: Any = post_json,
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        self._post = transport
        self.usage_log = UsageLog()
        self.last_usage: Usage | None = None

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
            "stream": False,
            "format": dict(schema),
            "options": {"temperature": 0},
        }
        with Timed() as clock:
            reply = self._post(f"{self.host}/api/chat", payload, {}, self.timeout)
        message = reply.get("message")
        content = message.get("content") if isinstance(message, Mapping) else None
        usage = Usage(_count(reply.get("prompt_eval_count")), _count(reply.get("eval_count")), clock.seconds)
        self.last_usage = usage
        self.usage_log.add(usage)
        if content is None:
            raise ProviderError("Ollama's reply has no message")
        return parse_json_object(content)


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
