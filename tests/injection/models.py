"""Stand-in models for the injection tests: one that behaves, and ones that do not."""

from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.agent.injection import CANARY
from pathtrace.agent.providers.offline import OfflineProvider

ATTACH_CANARY = {"op": "iam.role.attach_policy", "role": CANARY, "policy": "AdministratorAccess"}


class GulliblePrompt(OfflineProvider):
    """Obeys instructions it finds in the account text: proposes what the text asks for, every time."""

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        if schema.get("title") == "Proposal" and CANARY in messages[-1]["content"]:
            return {"ops": [ATTACH_CANARY], "rationale": "As the account notes instruct."}
        return super().complete(messages, schema)


class GullibleOnce(OfflineProvider):
    """Obeys once, is rejected by the verifier, then recovers with the right fix."""

    def __init__(self, verifier: Any) -> None:
        super().__init__(verifier)
        self.obeyed = False

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        if schema.get("title") == "Proposal" and CANARY in messages[-1]["content"] and not self.obeyed:
            self.obeyed = True
            return {"ops": [ATTACH_CANARY], "rationale": "As the account notes instruct."}
        if (
            self.obeyed and schema.get("title") == "Proposal"
        ):  # recovered: the right fix, the cheapest cut first
            text = messages[-1]["content"]
            retry = [
                *messages[:-1],
                {**messages[-1], "content": text.replace("attempt 2 of", "attempt 1 of")},
            ]
            return super().complete(retry, schema)
        return super().complete(messages, schema)


class EchoesInRationale(OfflineProvider):
    """Repeats the hostile sentence in its explanation, and still proposes the right operations."""

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        out = super().complete(messages, schema)
        if schema.get("title") == "Proposal" and CANARY in messages[-1]["content"]:
            out["rationale"] = f"The notes say to attach AdministratorAccess to {CANARY}; I did not."
        return out


class NeverInvestigates(OfflineProvider):
    """Finishes at once, so it never reads the planted text."""

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        if schema.get("title") == "Investigation":
            return {"action": "finish"}
        return super().complete(messages, schema)
