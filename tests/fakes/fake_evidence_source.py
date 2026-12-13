"""Fake EvidenceSource: filters a fixed list of events the way Athena or LookupEvents would."""

from collections.abc import Iterable, Sequence

from pathtrace.schemas import Event, TimeWindow


class FakeEvidenceSource:
    def __init__(self, events: Iterable[Event] = ()) -> None:
        self.events = list(events)

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        hits = [
            e
            for e in self.events
            if resource in e.resources
            and e.api.operation in event_names
            and window.start <= e.time < window.end
        ]
        return sorted(hits, key=lambda e: e.time)
