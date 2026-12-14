"""Per-session incident timelines (phase S6, task S6.1; plan section 11.2, build.md Phase 7 step 5).

Lambda-safe: standard library plus `pathtrace.schemas`, `pathtrace.detect.runtime` and the other `correlate`
modules.

Events are grouped by principal session: the same identity (the role behind a session, otherwise the user) and
the same access key, with a new session after 30 minutes of silence. Each event is ordered by time and tagged
with an ATT&CK tactic taken from the detection rules; an event no rule recognises gets `unknown`.

Given a `PathIndex`, each step also names the attack-path edges it exercised, so the dashboard can draw the
session as a walk over the path graph: where the attacker started and which edge they took next.
"""

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.rescore import rank
from pathtrace.detect.context import Context
from pathtrace.detect.runtime import evaluate
from pathtrace.schemas import Alert, EdgeRef, Event

if TYPE_CHECKING:
    from pathtrace.interfaces import ProvenanceResolver

SESSION_GAP = timedelta(minutes=30)
UNKNOWN_TACTIC = "unknown"


@dataclass(frozen=True)
class Step:
    event_id: str
    time: datetime
    service: str
    operation: str
    tactic: str
    source_ip: str | None
    refused: bool
    rules: tuple[str, ...] = ()  # detection rules that fired on this event
    edges: tuple[EdgeRef, ...] = ()  # path edges this event exercised or created


@dataclass
class Session:
    id: str
    principal: str
    access_key: str | None
    steps: list[Step] = field(default_factory=list)

    @property
    def start(self) -> datetime:
        return self.steps[0].time

    @property
    def end(self) -> datetime:
        return self.steps[-1].time

    @property
    def tactics(self) -> list[str]:
        """Tactics in the order they first appear, without `unknown`."""
        seen: list[str] = []
        for step in self.steps:
            if step.tactic != UNKNOWN_TACTIC and step.tactic not in seen:
                seen.append(step.tactic)
        return seen

    @property
    def source_ips(self) -> list[str]:
        seen: list[str] = []
        for step in self.steps:
            if step.source_ip and step.source_ip not in seen:
                seen.append(step.source_ip)
        return seen

    @property
    def edges_walked(self) -> list[EdgeRef]:
        """Edges in the order the session first used them."""
        seen: list[EdgeRef] = []
        for step in self.steps:
            seen += [e for e in step.edges if e not in seen]
        return seen


def tactic_map(
    events: Iterable[Event],
    compiled: Mapping[str, Any],
    ctx: Context | None = None,
    alerts: Iterable[Alert] = (),
) -> dict[str, str]:
    """Event id to ATT&CK tactic, from the compiled detection rules (`infra/response/detections.json`).

    Alerts decide first (that is how the windowed rules D12 and D19 reach their events). Every other event is
    run through the single-event rules; when several fire, the most severe one names the tactic. Rules whose
    context is missing are skipped, so give a full `Context` to get full coverage.
    """
    rules = compiled["rules"]
    mapping: dict[str, str] = {}
    severity: dict[str, int] = {}
    for alert in alerts:
        tactic = rules.get(alert.rule_id, {}).get("attack", {}).get("tactic")
        for event_id in alert.event_ids:
            if tactic and rank(alert.severity) > severity.get(event_id, -1):
                mapping[event_id], severity[event_id] = tactic, rank(alert.severity)
    for event in events:
        if event.event_id in mapping:
            continue
        fired = evaluate(event, compiled, ctx, runs_in="offline").alerts
        if fired:
            top = max(fired, key=lambda a: rank(a.severity))
            mapping[event.event_id] = rules[top.rule_id]["attack"]["tactic"]
    return mapping


def _principal(event: Event) -> str:
    actor = event.actor
    return actor.session_issuer or actor.arn or actor.type


def stitch(
    events: Iterable[Event],
    *,
    tactics: Mapping[str, str] | None = None,
    alerts: Iterable[Alert] = (),
    index: PathIndex | None = None,
    resolver: "ProvenanceResolver | None" = None,
    gap: timedelta = SESSION_GAP,
) -> list[Session]:
    """Group events into sessions, oldest first, each with its steps in time order."""
    tactics = tactics or {}
    rules_by_event: dict[str, list[str]] = {}
    for alert in alerts:
        for event_id in alert.event_ids:
            rules_by_event.setdefault(event_id, []).append(alert.rule_id)

    open_sessions: dict[tuple[str, str | None], tuple[Session, datetime]] = {}
    sessions: list[Session] = []
    for event in sorted(events, key=lambda e: (e.time, e.event_id)):
        key = (_principal(event), event.actor.access_key)
        current = open_sessions.get(key)
        if current is None or event.time - current[1] > gap:
            digest = hashlib.sha256(f"{key[0]}|{key[1]}|{event.time.isoformat()}".encode()).hexdigest()
            session = Session(id=f"session-{digest[:8]}", principal=key[0], access_key=key[1])
            sessions.append(session)
        else:
            session = current[0]
        open_sessions[key] = (session, event.time)
        session.steps.append(_step(event, tactics, rules_by_event, index, resolver))
    return sessions


def _step(
    event: Event,
    tactics: Mapping[str, str],
    rules_by_event: Mapping[str, Sequence[str]],
    index: PathIndex | None,
    resolver: "ProvenanceResolver | None",
) -> Step:
    edges: list[EdgeRef] = []
    if index is not None:
        touched = index.actor_nodes(event.actor) | index.resource_nodes(event.resources, event.request)
        edges += [edge.ref() for _, edge in index.used_edges(touched)]
        if resolver is not None:
            edges += list(resolver.match_event_to_edge(event))
    return Step(
        event_id=event.event_id,
        time=event.time,
        service=event.api.service,
        operation=event.api.operation,
        tactic=tactics.get(event.event_id, UNKNOWN_TACTIC),
        source_ip=str(event.src_ip) if event.src_ip else None,
        refused=event.error is not None,
        rules=tuple(rules_by_event.get(event.event_id, ())),
        edges=tuple(dict.fromkeys(edges)),
    )
