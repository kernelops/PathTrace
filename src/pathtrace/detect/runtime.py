"""Evaluate events against the compiled rules, inside a Lambda or offline (phase S5; handoff H7).

Lambda-safe: standard library plus `pathtrace.schemas` and the two modules beside it. It reads the compiled
file `infra/response/detections.json`, not the YAML, so it needs no PyYAML and nothing to parse rule files.

    compiled = load_compiled("detections.json")              # once per cold start
    result = evaluate(to_event(record), compiled, ctx)       # per event
    for alert in result.alerts: ...                          # Alert objects, ready for the workflow
    for skip in result.skipped: ...                          # rules that could not run, with the reason

A rule whose context is missing is *skipped and reported*, never treated as "did not match". A skipped rule
is a gap in coverage and the caller should alarm on it.
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pathtrace.detect.context import Context
from pathtrace.detect.predicates import resolve
from pathtrace.schemas import Alert, Event, Severity

SUPPORTED_VERSION = 2
Channel = Literal["regional", "global"]


@dataclass(frozen=True)
class Skip:
    rule_id: str
    reason: str


@dataclass
class Evaluation:
    alerts: list[Alert] = field(default_factory=list)
    skipped: list[Skip] = field(default_factory=list)


def load_compiled(source: str | Path | Mapping[str, Any]) -> Mapping[str, Any]:
    """Read the compiled rules from a file, or accept them already parsed."""
    data = source if isinstance(source, Mapping) else json.loads(Path(source).read_text(encoding="utf-8"))
    if data.get("version") != SUPPORTED_VERSION:
        raise ValueError(f"unsupported compiled rules version: {data.get('version')!r}")
    return data


def alert_for(rule_id: str, meta: Mapping[str, Any], events: Sequence[Event]) -> Alert:
    """One alert for a rule that fired on these events (one event, or the events of a burst)."""
    first = events[0]
    resources: list[str] = []
    for event in events:
        resources += [r for r in event.resources if r not in resources]
    return Alert(
        rule_id=rule_id,
        attack_technique=meta["attack"]["technique"],
        severity=Severity(meta["severity"]),
        time=first.time,
        event_ids=[e.event_id for e in events],
        actor=first.actor,
        resources=resources,
    )


def reaches(meta: Mapping[str, Any], channel: Channel) -> bool:
    """True when events of this delivery channel can reach the rule (see `Rule.delivery`)."""
    delivery = meta.get("delivery", "regional")
    return delivery == "both" or delivery == channel


def evaluate(
    event: Event,
    compiled: Mapping[str, Any],
    ctx: Context | None = None,
    *,
    runs_in: str = "aws",
    channel: Channel | None = None,
) -> Evaluation:
    """Run every single-event rule that runs in `runs_in` against one event.

    `channel` says how the event arrived: `regional` from EventBridge in the account's region, `global` from
    the poller that reads CloudTrail in the global-events region (`detect/poll.py`). Only the rules that the
    channel can reach are run. `None` runs them all, which is what an offline replay wants.

    Rules that count events over a window are not evaluated here; they need the whole stream
    (`pathtrace.detect.offline`).
    """
    ctx = ctx or Context()
    result = Evaluation()
    for rule_id, meta in compiled["rules"].items():
        if runs_in not in meta["runs_in"] or "window" in meta:
            continue
        if channel is not None and not reaches(meta, channel):
            continue
        missing = ctx.missing(tuple(meta["needs"]))
        if missing:
            result.skipped.append(Skip(rule_id, f"missing context: {', '.join(missing)}"))
            continue
        if resolve(meta["predicate"]).fn(event, ctx):
            result.alerts.append(alert_for(rule_id, meta, [event]))
    return result
