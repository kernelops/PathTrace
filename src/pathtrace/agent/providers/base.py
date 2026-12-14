"""What every LLM provider shares (phase S8, task S8.1): errors, usage, JSON parsing and a small HTTP client.

A provider implements `pathtrace.interfaces.LlmProvider`: `complete(messages, schema) -> dict`. It returns
the JSON object the model produced. It does **not** decide whether the object is good: the agent validates it
against the patch language, and the verifier decides whether a patch is safe.

Providers record tokens and latency for every call (`usage_log`), which is the cost half of the ablation M11.
Nothing here reads or writes AWS. Keys come from an environment variable that the caller names; they are never
logged, never put in an error message, and never taken from a command-line argument.
"""

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 8_000_000
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
_FENCE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL)


class ProviderError(Exception):
    """The model could not be reached or did not answer with a JSON object. Never contains a key."""


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0


@dataclass
class UsageLog:
    calls: list[Usage] = field(default_factory=list)

    def add(self, usage: Usage) -> None:
        self.calls.append(usage)

    @property
    def total(self) -> Usage:
        return Usage(
            sum(c.prompt_tokens for c in self.calls),
            sum(c.completion_tokens for c in self.calls),
            sum(c.seconds for c in self.calls),
        )


Transport = Any  # Callable[[str, Mapping[str, Any], Mapping[str, str], float], dict[str, Any]]


def post_json(
    url: str, payload: Mapping[str, Any], headers: Mapping[str, str], timeout: float
) -> dict[str, Any]:
    """POST JSON and return the JSON object that comes back. https only, except for a local Ollama."""
    parsed = urlparse(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS):
        raise ProviderError("model endpoints must use https (plain http is allowed only for localhost)")
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"the model endpoint answered HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderError(f"the model endpoint could not be reached: {type(exc).__name__}") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise ProviderError("the model's reply is larger than expected")
    try:
        data = json.loads(body)
    except ValueError:
        raise ProviderError("the model endpoint did not return JSON") from None
    if not isinstance(data, dict):
        raise ProviderError("the model endpoint did not return a JSON object")
    return data


def parse_json_object(text: Any) -> dict[str, Any]:
    """The JSON object in a model's text answer. Tolerates a code fence or text around the object."""
    if not isinstance(text, str):
        raise ProviderError("the model returned no text")
    candidate = text.strip()
    if match := _FENCE.match(candidate):
        candidate = match.group(1)
    for attempt in (candidate, candidate[candidate.find("{") : candidate.rfind("}") + 1]):
        try:
            value = json.loads(attempt)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    raise ProviderError("the model's answer is not a JSON object")


class Timed:
    """Measure the seconds a call takes."""

    def __enter__(self) -> "Timed":
        self.start = time.perf_counter()
        self.seconds = 0.0
        return self

    def __exit__(self, *exc: object) -> None:
        self.seconds = time.perf_counter() - self.start
