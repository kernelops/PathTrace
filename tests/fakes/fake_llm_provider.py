"""Fake LlmProvider: replays queued responses and records what it was asked."""

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any


class FakeLlmProvider:
    def __init__(self, responses: Sequence[dict[str, Any]] = ()) -> None:
        self._responses = [deepcopy(r) for r in responses]
        self.calls: list[tuple[list[dict[str, str]], dict[str, Any]]] = []

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        self.calls.append(([dict(m) for m in messages], dict(schema)))
        if not self._responses:
            raise RuntimeError("FakeLlmProvider has no more queued responses")
        return self._responses.pop(0)
