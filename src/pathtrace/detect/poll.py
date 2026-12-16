"""Polling for the events EventBridge cannot deliver (adaptation to the Free-plan account; phase S5).

IAM, global STS and console sign-in calls are recorded in us-east-1. This account cannot run EventBridge
there (docs/aws-account-notes.md), so the rules that depend on them (`delivery: global` or `both`) are fed by
a poller instead: an EventBridge Scheduler job in the home region starts a Lambda every minute, which reads
CloudTrail `LookupEvents` in us-east-1 and passes the items to `evaluate_polled`.

This module is the part of that Lambda that is not AWS: which queries to make, which time window to ask for,
how to drop what an earlier poll already returned, and how to run the rules on what is left. The boto3 call
itself, the page loop (`NextToken`), the schedule and the store of seen ids belong to N6.

Lambda-safe: standard library plus `pathtrace.schemas`, `pathtrace.normalise` and the modules beside it.

    plan = poll_plan(compiled)                                   # once per cold start
    start, end = poll_window(watermark, now)                     # watermark: newest event time of last poll
    for request in lookup_requests(plan, start, end):            # one kwargs dict per LookupEvents query
        items += lookup_events(**request)                        # N6: boto3 client for plan.region, all pages
    result = evaluate_polled(items, compiled, ctx, seen_ids)     # alerts, and the ids to remember
    # store result.new_ids (with a TTL a little over the overlap) and result.newest as the next watermark

**Delay.** An event is visible to LookupEvents some minutes after the call (CloudTrail's own delivery lag),
plus up to one poll interval. A poll therefore asks again for the last `overlap` and drops what it has
already seen. Detection time for these rules is longer than for regional ones, and MTTD must be reported
separately for the two (docs/aws-account-notes.md).
"""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pathtrace.detect.context import Context
from pathtrace.detect.runtime import Evaluation, evaluate
from pathtrace.normalise import to_events
from pathtrace.schemas import Event
from pathtrace.schemas.event import GLOBAL_EVENT_REGION

DEFAULT_OVERLAP = timedelta(minutes=15)  # CloudTrail can take about this long to show an event
DEFAULT_MAX_SPAN = timedelta(hours=1)  # never ask for more than this in one poll, whatever the watermark says
PAGE_SIZE = 50  # the most LookupEvents returns per page
INTERVAL_SECONDS = 60


@dataclass(frozen=True)
class PollPlan:
    """What to ask CloudTrail for, derived from the compiled rules that need polling."""

    region: str
    rule_ids: tuple[str, ...]
    # (AttributeKey, AttributeValue) pairs. Empty with `unfiltered` False means nothing needs polling.
    lookups: tuple[tuple[str, str], ...]
    unfiltered: bool  # some rule needs every event, so read without a filter

    @property
    def needed(self) -> bool:
        return bool(self.rule_ids)


def poll_plan(compiled: Mapping[str, Any]) -> PollPlan:
    rules = {
        rule_id: meta
        for rule_id, meta in compiled["rules"].items()
        if "poll" in meta and "aws" in meta["runs_in"]
    }
    lookups: dict[tuple[str, str], None] = {}  # a dict keeps the order and drops repeats
    unfiltered = False
    for meta in rules.values():
        queries = meta["poll"]["lookups"]
        if not queries:
            unfiltered = True
        for query in queries:
            lookups[(query["AttributeKey"], query["AttributeValue"])] = None
    return PollPlan(
        region=compiled.get("global_region", GLOBAL_EVENT_REGION),
        rule_ids=tuple(sorted(rules)),
        lookups=tuple(lookups),
        unfiltered=unfiltered,
    )


def poll_window(
    watermark: datetime | None,
    now: datetime,
    *,
    overlap: timedelta = DEFAULT_OVERLAP,
    max_span: timedelta = DEFAULT_MAX_SPAN,
) -> tuple[datetime, datetime]:
    """The time range to ask for: from `overlap` before the last poll's newest event, to now.

    The first poll (no watermark) asks for the last `overlap`. A watermark far in the past, for example
    after the poller was off, is cut to `max_span` so one poll stays small; the gap is the caller's to alarm
    on.
    """
    start = now - overlap if watermark is None else watermark - overlap
    return max(start, now - max_span), now


def lookup_requests(
    plan: PollPlan, start: datetime, end: datetime, *, page_size: int = PAGE_SIZE
) -> list[dict[str, Any]]:
    """Keyword arguments for `cloudtrail.lookup_events`, one dict per query."""
    if not plan.needed:
        return []
    base: dict[str, Any] = {"StartTime": start, "EndTime": end, "MaxResults": page_size}
    if plan.unfiltered:
        return [base]  # one unfiltered read covers every filtered one
    return [{**base, "LookupAttributes": [{"AttributeKey": k, "AttributeValue": v}]} for k, v in plan.lookups]


@dataclass
class PollResult:
    evaluation: Evaluation = field(default_factory=Evaluation)
    fetched: int = 0  # items received
    invalid: int = 0  # items that were not API records and were dropped
    duplicates: int = 0  # events an earlier poll (or this one) already returned
    new_ids: list[str] = field(default_factory=list)  # ids to remember so the next poll drops them
    newest: datetime | None = None  # the next watermark


def fresh_events(events: Iterable[Event], seen: Collection[str]) -> tuple[list[Event], int]:
    """The events not in `seen` (nor repeated within the batch), oldest first, and how many were dropped."""
    known = set(seen)
    fresh: list[Event] = []
    dropped = 0
    for event in sorted(events, key=lambda e: (e.time, e.event_id)):
        if event.event_id in known:
            dropped += 1
            continue
        known.add(event.event_id)
        fresh.append(event)
    return fresh, dropped


def evaluate_polled(
    items: Sequence[Mapping[str, Any]],
    compiled: Mapping[str, Any],
    ctx: Context | None = None,
    seen: Collection[str] = (),
) -> PollResult:
    """Run the rules that polled events can reach on the new events among `items`.

    `items` are `LookupEvents` items (each holds the CloudTrail record as a JSON string). Events recorded
    in another region than the global one are still run; the poller asked for one region, and the rules
    decide.
    """
    events = to_events(list(items), skip_invalid=True)
    fresh, duplicates = fresh_events(events, seen)
    result = PollResult(
        fetched=len(items),
        invalid=len(items) - len(events),
        duplicates=duplicates,
        new_ids=[e.event_id for e in fresh],
        newest=max((e.time for e in fresh), default=None),
    )
    for event in fresh:
        one = evaluate(event, compiled, ctx, channel="global")
        result.evaluation.alerts += one.alerts
        for skip in one.skipped:
            if skip not in result.evaluation.skipped:
                result.evaluation.skipped.append(skip)
    return result
