"""Amazon Bedrock behind the common LLM interface (phase N7; build.md Phase 8 step 6).

Bedrock is the managed-model option for the agent. It uses the Converse API, which speaks one request
shape to every model on Bedrock (Claude, Llama, Mistral, Nova and the rest), so switching model is a one-line
change. The AWS credentials come from the session the caller passes (the same `pt-admin`/role story as the
rest of PathTrace); nothing here reads a key from the environment or the command line.

    provider = BedrockProvider(model="anthropic.claude-3-5-sonnet-20240620-v1:0", region="ap-southeast-2")

To get JSON that fits the schema, `json_mode="schema"` (the default) gives the model a single "tool" whose
input *is* the schema and forces it to call that tool, so Bedrock returns a structured object. `json_mode=
"object"` just asks for JSON in the prompt and parses the text, for a model that does not support tools; the
agent's own validation does the checking either way.

This is the one provider that reaches AWS, so it imports boto3 only inside a function (never at module load)
and `tests/unit/test_agent_tools.py` checks that, the same rule the credential sandbox follows. Note that
the agent's own `run()` strips every AWS credential for the length of a run (`without_aws_credentials`), so
Bedrock is for callers outside that sandbox, or for runs the operator deliberately gives credentials to.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pathtrace.agent.providers.base import (
    ProviderError,
    Timed,
    Usage,
    UsageLog,
    parse_json_object,
)


class BedrockProvider:
    def __init__(
        self,
        model: str,
        region: str,
        *,
        session: Any = None,
        client: Any = None,
        json_mode: Literal["schema", "object"] = "schema",
        timeout: float = 120.0,
    ) -> None:
        self.model = model
        self.region = region
        self.json_mode = json_mode
        self.timeout = timeout
        self._session = session
        self._client = client
        self.usage_log = UsageLog()
        self.last_usage: Usage | None = None

    def _runtime(self) -> Any:
        if self._client is None:
            import boto3

            session = self._session or boto3.Session()
            self._client = session.client(
                "bedrock-runtime",
                region_name=self.region,
                config=_timeout_config(self.timeout),
            )
        return self._client

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        system, conversation = _split_messages(messages)
        params: dict[str, Any] = {
            "modelId": self.model,
            "messages": conversation,
            "inferenceConfig": {"temperature": 0},
        }
        if system:
            params["system"] = system
        if self.json_mode == "schema":
            name = str(schema.get("title", "answer")).replace(" ", "_") or "answer"
            params["toolConfig"] = {
                "tools": [
                    {
                        "toolSpec": {
                            "name": name,
                            "description": "Return the answer as a JSON object that fits the schema.",
                            "inputSchema": {"json": dict(schema)},
                        }
                    }
                ],
                "toolChoice": {"tool": {"name": name}},
            }

        with Timed() as clock:
            reply = self._converse(params)

        usage_block = reply.get("usage")
        usage_block = usage_block if isinstance(usage_block, Mapping) else {}
        usage = Usage(
            _count(usage_block.get("inputTokens")),
            _count(usage_block.get("outputTokens")),
            clock.seconds,
        )
        self.last_usage = usage
        self.usage_log.add(usage)
        return _extract_answer(reply)

    def _converse(self, params: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return self._runtime().converse(**params)
        except ProviderError:
            raise
        except Exception as exc:  # botocore ClientError and friends, never carrying a key
            raise ProviderError(f"the Bedrock model could not be reached: {type(exc).__name__}") from None


def _split_messages(
    messages: Sequence[Mapping[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Converse keeps the system prompt apart and wants user/assistant turns as content blocks."""
    system: list[dict[str, Any]] = []
    conversation: list[dict[str, Any]] = []
    for message in messages:
        role = message["role"]
        content = message["content"]
        if role == "system":
            system.append({"text": content})
        else:
            turn_role = "assistant" if role == "assistant" else "user"
            conversation.append({"role": turn_role, "content": [{"text": content}]})
    if not conversation:
        raise ProviderError("a Bedrock conversation needs at least one user message")
    return system, conversation


def _extract_answer(reply: Mapping[str, Any]) -> dict[str, Any]:
    output = reply.get("output")
    message = output.get("message") if isinstance(output, Mapping) else None
    content = message.get("content") if isinstance(message, Mapping) else None
    if not isinstance(content, list):
        raise ProviderError("the Bedrock reply has no message content")
    for block in content:
        if isinstance(block, Mapping) and isinstance(block.get("toolUse"), Mapping):
            tool_input = block["toolUse"].get("input")
            if isinstance(tool_input, dict):
                return tool_input
    for block in content:
        if isinstance(block, Mapping) and isinstance(block.get("text"), str):
            return parse_json_object(block["text"])
    raise ProviderError("the Bedrock reply has no JSON answer")


def _timeout_config(timeout: float) -> Any:
    from botocore.config import Config

    return Config(read_timeout=timeout, connect_timeout=min(timeout, 10.0), retries={"max_attempts": 2})


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
