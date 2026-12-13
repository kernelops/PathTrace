"""Fake RulePredicate: matches events by API operation name."""

from collections.abc import Iterable

from pathtrace.schemas import Event


class FakeRulePredicate:
    def __init__(self, operations: Iterable[str] = ()) -> None:
        self.operations = set(operations)

    def matches(self, event: Event) -> bool:
        return event.api.operation in self.operations
