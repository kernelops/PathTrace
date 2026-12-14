"""The LLM providers: Ollama and an OpenAI-compatible API. No test reaches a network."""

import json
import urllib.error
import urllib.request

import pytest

from pathtrace.agent.providers import (
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
    make_provider,
)
from pathtrace.agent.providers.base import MAX_RESPONSE_BYTES, parse_json_object, post_json
from pathtrace.interfaces import LlmProvider

MESSAGES = [{"role": "system", "content": "rules"}, {"role": "user", "content": "task"}]
SCHEMA = {"title": "Proposal", "type": "object", "properties": {"ops": {"type": "array"}}}
KEY = "sk-test-0123456789abcdef"


class Net:
    """A stand-in transport: records the request and answers with a reply or an error."""

    def __init__(self, reply=None, error: Exception | None = None) -> None:
        self.reply, self.error, self.calls = reply, error, []

    def __call__(self, url, payload, headers, timeout):
        self.calls.append((url, payload, dict(headers), timeout))
        if self.error:
            raise self.error
        return self.reply


# ---------- JSON out of a model's text ----------


@pytest.mark.parametrize(
    "text",
    [
        '{"ops": []}',
        '  {"ops": []}\n',
        '```json\n{"ops": []}\n```',
        '```\n{"ops": []}\n```',
        'Here is the patch: {"ops": []} Hope it helps.',
    ],
)
def test_a_json_object_is_found_in_the_models_text(text):
    assert parse_json_object(text) == {"ops": []}


@pytest.mark.parametrize("text", ["", "no braces", "[1, 2]", '"text"', "{broken", None, 5])
def test_text_without_a_json_object_is_an_error(text):
    with pytest.raises(ProviderError):
        parse_json_object(text)


# ---------- Ollama ----------


def test_ollama_sends_a_structured_request_and_returns_the_object():
    net = Net({"message": {"content": '{"ops": [1]}'}, "prompt_eval_count": 120, "eval_count": 30})
    provider = OllamaProvider("llama3.1:8b", transport=net)
    assert isinstance(provider, LlmProvider)
    assert provider.complete(MESSAGES, SCHEMA) == {"ops": [1]}
    url, payload, headers, timeout = net.calls[0]
    assert url == "http://localhost:11434/api/chat" and headers == {}
    assert payload["model"] == "llama3.1:8b" and payload["stream"] is False
    assert payload["format"] == SCHEMA and payload["options"] == {"temperature": 0}
    assert payload["messages"] == MESSAGES and timeout == 300.0


def test_ollama_records_tokens_and_time_for_each_call():
    net = Net({"message": {"content": "{}"}, "prompt_eval_count": 100, "eval_count": 20})
    provider = OllamaProvider("m", transport=net)
    provider.complete(MESSAGES, SCHEMA)
    provider.complete(MESSAGES, SCHEMA)
    assert provider.last_usage is not None and provider.last_usage.prompt_tokens == 100
    total = provider.usage_log.total
    assert (total.prompt_tokens, total.completion_tokens) == (200, 40) and total.seconds >= 0


def test_ollama_tolerates_missing_counts_and_refuses_a_reply_without_a_message():
    provider = OllamaProvider("m", transport=Net({"message": {"content": "{}"}}))
    provider.complete(MESSAGES, SCHEMA)
    assert provider.last_usage.prompt_tokens == 0  # type: ignore[union-attr]
    for reply in ({}, {"message": None}, {"message": {"content": "not json"}}):
        with pytest.raises(ProviderError):
            OllamaProvider("m", transport=Net(reply)).complete(MESSAGES, SCHEMA)


def test_ollama_takes_a_host_and_passes_transport_errors_on():
    provider = OllamaProvider("m", "http://127.0.0.1:9999/", transport=Net(error=ProviderError("down")))
    with pytest.raises(ProviderError, match="down"):
        provider.complete(MESSAGES, SCHEMA)
    assert OllamaProvider("m", "http://127.0.0.1:9999/").host == "http://127.0.0.1:9999"


# ---------- an OpenAI-compatible API ----------


def reply(content='{"ops": []}', usage=None):
    return {"choices": [{"message": {"content": content}}], "usage": usage or {}}


def make(net, **kw):
    return OpenAICompatibleProvider(
        "https://api.example.com/v1/", "small-model", "TEST_API_KEY", transport=net, **kw
    )


def test_the_key_is_read_from_the_named_variable_and_sent_only_as_a_bearer_header(monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", KEY)
    net = Net(reply(usage={"prompt_tokens": 50, "completion_tokens": 9}))
    provider = make(net)
    assert isinstance(provider, LlmProvider)
    assert provider.complete(MESSAGES, SCHEMA) == {"ops": []}
    url, payload, headers, _ = net.calls[0]
    assert url == "https://api.example.com/v1/chat/completions"
    assert headers == {"Authorization": f"Bearer {KEY}"}
    assert KEY not in json.dumps(payload)
    assert payload["temperature"] == 0 and payload["messages"] == MESSAGES
    assert payload["response_format"]["type"] == "json_schema"
    assert payload["response_format"]["json_schema"]["name"] == "Proposal"
    assert (provider.last_usage.prompt_tokens, provider.last_usage.completion_tokens) == (50, 9)  # type: ignore[union-attr]


def test_json_object_mode_asks_for_any_object(monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", KEY)
    net = Net(reply())
    make(net, json_mode="object").complete(MESSAGES, SCHEMA)
    assert net.calls[0][1]["response_format"] == {"type": "json_object"}


def test_a_missing_key_is_an_error_that_names_the_variable_and_makes_no_call(monkeypatch):
    monkeypatch.delenv("TEST_API_KEY", raising=False)
    net = Net(reply())
    with pytest.raises(ProviderError, match="TEST_API_KEY"):
        make(net).complete(MESSAGES, SCHEMA)
    assert net.calls == []


@pytest.mark.parametrize(
    "bad", [{}, {"choices": []}, {"choices": [{}]}, {"choices": [{"message": {}}]}, reply("not json")]
)
def test_a_reply_without_an_answer_is_an_error(monkeypatch, bad):
    monkeypatch.setenv("TEST_API_KEY", KEY)
    with pytest.raises(ProviderError):
        make(Net(bad)).complete(MESSAGES, SCHEMA)


def test_the_key_never_appears_in_an_error(monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", KEY)
    for error in (
        ProviderError("the model endpoint answered HTTP 401"),
        ProviderError("could not be reached"),
    ):
        with pytest.raises(ProviderError) as caught:
            make(Net(error=error)).complete(MESSAGES, SCHEMA)
        assert KEY not in str(caught.value)


# ---------- the HTTP client ----------


def test_plain_http_is_allowed_only_for_localhost():
    for url in ("http://example.com/api", "ftp://localhost/x", "file:///etc/passwd"):
        with pytest.raises(ProviderError, match="https"):
            post_json(url, {}, {}, 1.0)


def test_http_errors_and_network_failures_become_provider_errors_without_headers(monkeypatch):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 429, "Too Many", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    with pytest.raises(ProviderError, match="HTTP 429") as caught:
        post_json("https://api.example.com/x", {}, {"Authorization": f"Bearer {KEY}"}, 1.0)
    assert KEY not in str(caught.value)

    def unreachable(request, timeout):
        raise TimeoutError

    monkeypatch.setattr(urllib.request, "urlopen", unreachable)
    with pytest.raises(ProviderError, match="could not be reached"):
        post_json("https://api.example.com/x", {}, {}, 1.0)


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, limit: int = -1) -> bytes:
        return self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"not json", "did not return JSON"),
        (b"[1]", "JSON object"),
        (b"x" * (MAX_RESPONSE_BYTES + 5), "larger"),
    ],
)
def test_a_reply_that_is_not_a_json_object_or_is_huge_is_refused(monkeypatch, body, message):
    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout: FakeResponse(body))
    with pytest.raises(ProviderError, match=message):
        post_json("http://localhost:11434/api/chat", {}, {}, 1.0)


def test_a_good_reply_is_parsed(monkeypatch):
    seen = {}

    def serve(request, timeout):
        seen["body"] = json.loads(request.data)
        seen["headers"] = dict(request.header_items())
        return FakeResponse(b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", serve)
    assert post_json("http://localhost:11434/api/chat", {"a": 1}, {"X-Test": "1"}, 1.0) == {"ok": True}
    assert seen["body"] == {"a": 1} and seen["headers"]["X-test"] == "1"


# ---------- the factory ----------


def test_make_provider_builds_what_the_command_line_names():
    assert isinstance(make_provider("ollama", "m"), OllamaProvider)
    provider = make_provider("openai", "m", base_url="https://x/v1", api_key_env="K", json_mode="object")
    assert isinstance(provider, OpenAICompatibleProvider) and provider.json_mode == "object"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "bedrock", "model": "m"},
        {"kind": "openai", "model": "m"},
        {"kind": "openai", "model": "m", "base_url": "https://x"},
        {"kind": "openai", "model": "m", "base_url": "https://x", "api_key_env": "K", "json_mode": "xml"},
    ],
)
def test_make_provider_refuses_what_it_cannot_build(kwargs):
    with pytest.raises(ValueError):
        make_provider(**kwargs)
