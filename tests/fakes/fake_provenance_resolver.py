"""Fake ProvenanceResolver: attaches canned provenance to edges, so S6 and S9 can run before N5 exists."""

from collections.abc import Mapping, Sequence

from pathtrace.interfaces import EvidenceSource
from pathtrace.schemas import EdgeRef, Event, Path, Provenance

_UNKNOWN = Provenance(confidence="unknown", reason="no event recorded in the fake")


class FakeProvenanceResolver:
    """`provenance`: edge to its creating change. `edge_events`: event id to the edges it creates."""

    def __init__(
        self,
        provenance: Mapping[EdgeRef, Provenance] | None = None,
        edge_events: Mapping[str, Sequence[EdgeRef]] | None = None,
    ) -> None:
        self.provenance = dict(provenance or {})
        self.edge_events = {k: list(v) for k, v in (edge_events or {}).items()}

    def annotate(self, paths: Sequence[Path], source: EvidenceSource) -> list[Path]:
        out: list[Path] = []
        for path in paths:
            edges = [
                e.model_copy(update={"provenance": self.provenance.get(e.ref(), _UNKNOWN)})
                for e in path.edges
            ]
            dated = [(e.provenance.time, e.provenance) for e in edges if e.provenance and e.provenance.time]
            # The edge with the latest creating event completed the path.
            birth_time, completing = max(dated, key=lambda pair: pair[0]) if dated else (None, None)
            out.append(
                path.model_copy(
                    update={"edges": edges, "birth_time": birth_time, "completing_event": completing}
                )
            )
        return out

    def match_event_to_edge(self, event: Event) -> list[EdgeRef]:
        return list(self.edge_events.get(event.event_id, []))
