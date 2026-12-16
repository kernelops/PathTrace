"""LLM providers behind one interface: Ollama and a free API (phase S8), Bedrock (N7).

Every provider implements `pathtrace.interfaces.LlmProvider`. `make_provider` builds one from the names the
command line uses. Bedrock lives in `providers/bedrock.py`, which N7 writes, and is not imported here.
"""

from typing import Any

from pathtrace.agent.providers.base import ProviderError, Usage, UsageLog
from pathtrace.agent.providers.ollama import DEFAULT_HOST, OllamaProvider
from pathtrace.agent.providers.openai_compat import OpenAICompatibleProvider

__all__ = [
    "OllamaProvider",
    "OpenAICompatibleProvider",
    "ProviderError",
    "Usage",
    "UsageLog",
    "make_provider",
]


def make_provider(
    kind: str,
    model: str,
    *,
    host: str | None = None,
    base_url: str | None = None,
    api_key_env: str | None = None,
    json_mode: str = "schema",
    region: str | None = None,
) -> Any:
    """`kind` is `ollama`, `openai` or `bedrock`. A key, when needed, is named by `api_key_env`."""
    if kind == "ollama":
        return OllamaProvider(model, host or DEFAULT_HOST)
    if kind == "openai":
        if not base_url or not api_key_env:
            raise ValueError("the openai provider needs --base-url and --api-key-env")
        if json_mode not in ("schema", "object"):
            raise ValueError("json mode is 'schema' or 'object'")
        return OpenAICompatibleProvider(base_url, model, api_key_env, json_mode=json_mode)  # type: ignore[arg-type]
    if kind == "bedrock":
        from pathtrace.agent.providers.bedrock import BedrockProvider

        if json_mode not in ("schema", "object"):
            raise ValueError("json mode is 'schema' or 'object'")
        return BedrockProvider(model, region or "ap-southeast-2", json_mode=json_mode)  # type: ignore[arg-type]
    raise ValueError(f"unknown provider {kind!r}: use ollama, openai or bedrock")
