"""The provenance resolver: for every edge of every path, find the event that made it true, then
work out when the path first existed and which single change completed it (plan section 10.2).

Pure given an EvidenceSource: the source is the only thing that talks to AWS, so the resolver is
tested offline with an in-memory source (see provenance/sources.py and the tests).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from pathtrace.interfaces import EvidenceSource
from pathtrace.provenance.edge_events import (
    classify_origin,
    event_matches_edge,
    match_event_to_edge,
    plan_for,
)
from pathtrace.schemas import Edge, Event, Provenance, TimeWindow
from pathtrace.schemas import Path as AttackPath


class ProvenanceResolver:
    """Implements the ProvenanceResolver interface (plan N5).

    `deployer_arns`: identities whose changes count as infrastructure-as-code (our Terraform
    deployer), used to tell IaC changes from manual drift.
    `validated_windows`: time windows whose CloudTrail digests passed `validate-logs`; only events in
    a validated window can be labelled `confirmed` (the schema enforces this too).
    """

    def __init__(
        self,
        edges: Iterable[Edge] = (),
        *,
        nodes: Iterable[object] = (),
        deployer_arns: Sequence[str] = (),
        validated: bool = False,
    ) -> None:
        self._edges = list(edges)
        self._nodes = {getattr(n, "id", None): n for n in nodes}
        self._deployer_arns = tuple(deployer_arns)
        self._validated = validated

    # -- the two interface methods -------------------------------------------------
    def annotate(self, paths: Sequence[AttackPath], source: EvidenceSource) -> list[AttackPath]:
        # Fetch the evidence ONCE, not per edge: ask the source for every event name any edge cares
        # about, then match in memory. This turns ~100 Athena queries into one.
        window = (source.window() if hasattr(source, "window") else None) or _MAX_WINDOW
        names: set[str] = set()
        for path in paths:
            for edge in path.edges:
                names.update(plan_for(edge, self._nodes).event_names)
        prefetched = source.events_for("", sorted(names), window) if names else []
        source_name = getattr(source, "name", None)

        out: list[AttackPath] = []
        for path in paths:
            new_edges = [self._annotate_edge(e, prefetched, source_name) for e in path.edges]
            provs = [e.provenance for e in new_edges if e.provenance]
            birth, completing = self._birth(provs)
            out.append(
                path.model_copy(
                    update={"edges": new_edges, "birth_time": birth, "completing_event": completing}
                )
            )
        return out

    def match_event_to_edge(self, event: Event):  # -> list[EdgeRef]
        return [e.ref() for e in match_event_to_edge(event, self._edges, self._nodes)]

    # -- internals -----------------------------------------------------------------
    def _annotate_edge(self, edge: Edge, candidates: Sequence[Event], source_name: str | None) -> Edge:
        plan = plan_for(edge, self._nodes)
        if not plan.event_names:
            prov = Provenance(confidence="unknown", reason=f"no event type is known for a {edge.type} edge")
            return edge.model_copy(update={"provenance": prov})

        matching = [ev for ev in candidates if event_matches_edge(ev, edge, self._nodes)]
        if not matching:
            prov = Provenance(
                confidence="unknown",
                reason="no creating event found (it may predate the trail, or not be logged)",
            )
            return edge.model_copy(update={"provenance": prov})

        latest = max(matching, key=lambda e: e.time)  # the newest relevant change wins
        origin = classify_origin(latest, self._deployer_arns)
        inferred = source_name == "config"
        confidence = "confirmed" if (self._validated and not inferred) else "inferred"
        prov = Provenance(
            confidence=confidence,
            evidence_source=source_name,
            validated=self._validated and not inferred,
            event_id=latest.event_id,
            event_name=latest.api.operation,
            time=latest.time,
            actor=latest.actor.arn,
            source_ip=latest.src_ip,
            user_agent=latest.user_agent,
            origin=origin.origin,
            drift=origin.drift,
        )
        return edge.model_copy(update={"provenance": prov})

    @staticmethod
    def _birth(provs: Sequence[Provenance]) -> tuple[object | None, Provenance | None]:
        """Path birth time is the time of the newest edge; that edge's change is the completing one.
        If any edge has no known time, the birth time is unknown (we cannot prove when it completed)."""
        timed = [p for p in provs if p.time is not None]
        if not provs or len(timed) != len(provs):
            return None, None
        completing = max(timed, key=lambda p: p.time)  # type: ignore[arg-type,return-value]
        return completing.time, completing


# A very wide default window for sources that do not narrow by time themselves.
from datetime import UTC, datetime  # noqa: E402

_MAX_WINDOW = TimeWindow(start=datetime(2015, 1, 1, tzinfo=UTC), end=datetime(2100, 1, 1, tzinfo=UTC))
