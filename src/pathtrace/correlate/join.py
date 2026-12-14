"""Joining alerts to attack paths (phase S6, task S6.1; plan section 11.2, build.md Phase 7 step 4).

Lambda-safe: standard library plus `pathtrace.schemas`, `pathtrace.interfaces` (types only) and the other
`correlate` modules.

Every alert gets at least one `PathLink`, so "this alert was correlated" can be told apart from "nobody ran
the correlator". An alert that touches no path gets a single link with `relation="unrelated"` and
`path_id=NO_PATH` (an empty string).

Four relations, strongest first:

| Relation | Test | Effect on the alert |
|---|---|---|
| `creates-edge` | the alert's event created an edge of the path | severity at least the path's |
| `uses-edge` | the actor and a resource are the two ends of an edge | none here; `rescore` sets O |
| `adjacent` | the alert touches a node of the path but no edge | one band up, never above the path's |
| `unrelated` | no overlap with any path | rule severity only |

"Creates" comes from two places: the edge's provenance (`Edge.provenance.event_id` equals one of the alert's
events) and `ProvenanceResolver.match_event_to_edge`, which says which edges an event would create or change.
"Uses" needs no resolver: the actor's identity, the instance named by an instance-profile session, and the
resources in the event become graph nodes through the `PathIndex`, and an edge is used when both of its
ends are among them. The same alert never counts an edge as both created and used.

Two flags that the plan names are not stored on the alert (it would need a new field in a shared contract).
They follow from the relation: a `creates-edge` link means "path-completing change" and a `uses-edge` link
means "attack in progress". `Correlated.path_completing` and `Correlated.in_progress` say so.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.rescore import SEVERITY_ORDER, band, rank
from pathtrace.schemas import Alert, EdgeRef, Event, PathLink, Relation, Severity

if TYPE_CHECKING:
    from pathtrace.interfaces import ProvenanceResolver

NO_PATH = ""
RELATION_ORDER: tuple[Relation, ...] = ("creates-edge", "uses-edge", "adjacent", "unrelated")


@dataclass(frozen=True)
class Correlated:
    """An alert after correlation, and what it was before."""

    alert: Alert
    original_severity: Severity

    @property
    def links(self) -> list[PathLink]:
        return self.alert.path_links

    def paths_with(self, relation: Relation) -> list[str]:
        return [link.path_id for link in self.links if link.relation == relation]

    @property
    def path_completing(self) -> bool:
        return any(link.relation == "creates-edge" for link in self.links)

    @property
    def in_progress(self) -> bool:
        return any(link.relation == "uses-edge" for link in self.links)

    @property
    def raised(self) -> bool:
        return rank(self.alert.severity) > rank(self.original_severity)


def _created(
    events: Sequence[Event],
    alert: Alert,
    index: PathIndex,
    resolver: "ProvenanceResolver | None",
) -> set[EdgeRef]:
    created: set[EdgeRef] = set()
    if resolver is not None:
        for event in events:
            created.update(resolver.match_event_to_edge(event))
    wanted = set(alert.event_ids)
    for path in index.paths.values():
        for edge in path.edges:
            if edge.provenance is not None and edge.provenance.event_id in wanted:
                created.add(edge.ref())
    return created


def _touched(events: Sequence[Event], alert: Alert, index: PathIndex) -> set[str]:
    touched = index.actor_nodes(alert.actor) | index.resource_nodes(alert.resources)
    for event in events:
        touched |= index.actor_nodes(event.actor) | index.resource_nodes(event.resources, event.request)
    return touched


def _severity(start: Severity, links: list[PathLink], index: PathIndex) -> Severity:
    severity = start
    for link in links:
        if link.relation == "creates-edge":
            severity = max(severity, band(index.paths[link.path_id].score), key=rank)
    strong = {link.path_id for link in links if link.relation in ("creates-edge", "uses-edge")}
    adjacent_only = {link.path_id for link in links if link.relation == "adjacent"} - strong
    if adjacent_only:
        cap = max((band(index.paths[p].score) for p in adjacent_only), key=rank)
        if rank(cap) > rank(severity):
            severity = SEVERITY_ORDER[rank(severity) + 1]  # one band up, and no higher than the path itself
    return severity


def correlate(
    alert: Alert,
    events: Sequence[Event],
    index: PathIndex,
    *,
    resolver: "ProvenanceResolver | None" = None,
) -> Correlated:
    """Join one alert to the paths. `events` may hold more than this alert's events; extras are ignored.

    An alert that already has `path_links` is returned as it is, so running the correlator twice cannot raise
    its severity twice.
    """
    if alert.path_links:
        return Correlated(alert, alert.severity)
    own = [e for e in events if e.event_id in set(alert.event_ids)]
    created = _created(own, alert, index, resolver)
    touched = _touched(own, alert, index)

    links: list[PathLink] = []
    linked: set[str] = set()
    for pid, path in index.paths.items():
        for edge in path.edges:
            if edge.ref() in created:
                links.append(PathLink(path_id=pid, relation="creates-edge", edge=edge.ref()))
                linked.add(pid)
    for pid, edge in index.used_edges(touched):
        if edge.ref() not in created:
            links.append(PathLink(path_id=pid, relation="uses-edge", edge=edge.ref()))
            linked.add(pid)
    for pid in index.paths_through(touched):
        if pid not in linked:
            links.append(PathLink(path_id=pid, relation="adjacent"))
    if not links:
        links.append(PathLink(path_id=NO_PATH, relation="unrelated"))

    order = {pid: n for n, pid in enumerate(index.paths)}
    links.sort(key=lambda link: (RELATION_ORDER.index(link.relation), order.get(link.path_id, 0)))
    severity = _severity(alert.severity, links, index)
    updated = alert.model_copy(update={"severity": severity, "path_links": links})
    return Correlated(updated, alert.severity)


def correlate_all(
    alerts: Iterable[Alert],
    events: Iterable[Event],
    index: PathIndex,
    *,
    resolver: "ProvenanceResolver | None" = None,
) -> list[Correlated]:
    pool = list(events)
    return [correlate(a, pool, index, resolver=resolver) for a in alerts]
