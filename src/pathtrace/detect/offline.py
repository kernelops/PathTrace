"""The offline detection engine (phase S5, task S5.1).

Runs every rule over saved events: a CloudTrail log file, Athena results, an EventBridge archive. Event
rules go through the same two steps as in AWS (the EventBridge pattern, then the predicate), so an offline
run answers "would this fire in AWS?". Rules that count events over time (D12 and D19) run here and only here.

    engine = OfflineEngine(load_rules(), Context(...))
    detection = engine.run(events)
    detection.alerts       # Alert objects, in time order
    detection.skipped      # rules that could not run, and why

A rule whose context is missing is skipped and listed, never read as "no match".
"""

from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from pathtrace.detect import compiler
from pathtrace.detect.context import Context
from pathtrace.detect.patterns import matches
from pathtrace.detect.predicates import _principal_key
from pathtrace.detect.rules import Rule
from pathtrace.detect.runtime import Skip, alert_for
from pathtrace.schemas import Alert, Event


def envelope_from_event(event: Event) -> dict[str, Any]:
    """The EventBridge event AWS would have delivered for this event, rebuilt from the normalised form.

    Only fields the rule patterns use are rebuilt faithfully (source, detail-type, the identity type, the
    request, response and error). That is enough to run a pattern offline; do not use it as a CloudTrail
    record.
    """
    service = event.api.service
    console = event.api.operation == "ConsoleLogin"
    detail: dict[str, Any] = {
        "eventSource": service,
        "eventName": event.api.operation,
        "eventTime": event.time.isoformat().replace("+00:00", "Z"),
        "userIdentity": {
            k: v for k, v in event.actor.model_dump().items() if k != "session_issuer" and v is not None
        },
    }
    # Back to CloudTrail's names for the identity fields.
    identity = detail["userIdentity"]
    if "access_key" in identity:
        identity["accessKeyId"] = identity.pop("access_key")
    if event.src_ip is not None:
        detail["sourceIPAddress"] = str(event.src_ip)
    if event.user_agent is not None:
        detail["userAgent"] = str(event.user_agent)
    for name, value in (
        ("requestParameters", event.request),
        ("responseElements", event.response),
        ("additionalEventData", event.additional),
    ):
        if value is not None:
            detail[name] = value
    if event.error is not None:
        if event.error.code:
            detail["errorCode"] = event.error.code
        if event.error.message:
            detail["errorMessage"] = str(event.error.message)
    return {
        "version": "0",
        "id": event.event_id,
        "detail-type": "AWS Console Sign In via CloudTrail" if console else "AWS API Call via CloudTrail",
        "source": "aws." + service.split(".")[0],
        "time": detail["eventTime"],
        **({"region": event.region} if event.region else {}),
        "resources": list(event.resources),
        "detail": detail,
    }


@dataclass
class Detection:
    alerts: list[Alert] = field(default_factory=list)
    skipped: list[Skip] = field(default_factory=list)

    def by_rule(self) -> dict[str, list[Alert]]:
        grouped: dict[str, list[Alert]] = defaultdict(list)
        for alert in self.alerts:
            grouped[alert.rule_id].append(alert)
        return dict(grouped)


class OfflineEngine:
    """`prefilter=False` skips the EventBridge pattern and runs only the predicates."""

    def __init__(self, rules: Sequence[Rule], ctx: Context | None = None, *, prefilter: bool = True) -> None:
        self.rules = list(rules)
        self.ctx = ctx or Context()
        self.prefilter = prefilter

    def run(self, events: Iterable[Event]) -> Detection:
        ordered = sorted(events, key=lambda e: (e.time, e.event_id))
        detection = Detection()
        runnable: list[Rule] = []
        for rule in self.rules:
            missing = self.ctx.missing(rule.needs)
            if missing:
                detection.skipped.append(Skip(rule.id, f"missing context: {', '.join(missing)}"))
            else:
                runnable.append(rule)
        compiled = compiler.compile_rules(self.rules)["rules"]
        for rule in runnable:
            if rule.window is not None:
                detection.alerts += self._burst(rule, compiled[rule.id], ordered)
            else:
                detection.alerts += self._each(rule, compiled[rule.id], ordered)
        detection.alerts.sort(key=lambda a: (a.time, a.rule_id))
        return detection

    def _fires(self, rule: Rule, event: Event) -> bool:
        if (
            self.prefilter
            and rule.eventbridge is not None
            and not matches(rule.eventbridge, envelope_from_event(event))
        ):
            return False
        return rule.impl.fn(event, self.ctx)

    def _each(self, rule: Rule, meta: dict[str, Any], events: Sequence[Event]) -> list[Alert]:
        return [alert_for(rule.id, meta, [e]) for e in events if self._fires(rule, e)]

    def _burst(self, rule: Rule, meta: dict[str, Any], events: Sequence[Event]) -> list[Alert]:
        """One alert per burst: `threshold` matching events by one principal within `seconds`."""
        window = rule.window
        assert window is not None
        excluded: frozenset[str] = getattr(self.ctx, window.unless_in) if window.unless_in else frozenset()
        span = timedelta(seconds=window.seconds)
        recent: dict[str, deque[Event]] = defaultdict(deque)
        alerts: list[Alert] = []
        for event in events:
            who = _principal_key(event)
            if who in excluded or not self._fires(rule, event):
                continue
            queue = recent[who]
            while queue and event.time - queue[0].time > span:
                queue.popleft()
            queue.append(event)
            if len(queue) >= window.threshold:
                alerts.append(alert_for(rule.id, meta, list(queue)))
                queue.clear()  # the next alert needs a fresh burst
        return alerts
