"""From an event to a running workflow: the part shared by `ingest` and the poller (phase N6).

Lambda-safe: standard library, boto3 and the response plane's own modules.

Two doors lead in:

* `ingest_record`: an EventBridge event that arrived through SQS (regional events, delivered in seconds);
* `poll_once`: a read of CloudTrail `LookupEvents` in us-east-1, every minute, for the IAM and sign-in events
  EventBridge cannot deliver in this account (delivery `global`; docs/aws-account-notes.md).

Both end in `start_runs`: for each alert, one run record (the conditional write is what stops a duplicate
delivery from becoming two runs) and one Step Functions execution named after the run, so starting it twice
is harmless too.
"""

import json
import logging
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError

from pathtrace.detect.patterns import matches
from pathtrace.detect.poll import (
    DEFAULT_OVERLAP,
    evaluate_polled,
    lookup_requests,
    poll_plan,
    poll_window,
)
from pathtrace.detect.runtime import evaluate
from pathtrace.normalise import to_event, to_events
from pathtrace.respond import metrics
from pathtrace.respond.actions import ACTIONS, TargetError, extract_target
from pathtrace.respond.runs import new_run, resource_label
from pathtrace.respond.runtime import Runtime
from pathtrace.schemas import Alert, Event

log = logging.getLogger(__name__)
MAX_PAGES = 20  # pages of 50 events per LookupEvents query, per poll
# An event stays in the "seen" list long enough to outlast the overlap the next polls ask for again.
SEEN_TTL = int(3 * DEFAULT_OVERLAP.total_seconds())


def sent_time(record: Mapping[str, Any]) -> datetime | None:
    """When EventBridge put the message into the queue (t1), from the SQS message attributes."""
    try:
        return datetime.fromtimestamp(int(record["attributes"]["SentTimestamp"]) / 1000, tz=UTC)
    except (KeyError, TypeError, ValueError):
        return None


def start_runs(
    rt: Runtime,
    alerts: Iterable[Alert],
    events: Iterable[Event],
    *,
    channel: str,
    t1: datetime,
    replay: bool = False,
) -> list[str]:
    """Record a run and start a workflow for every alert that does not have one. Returns the new run ids."""
    by_id = {e.event_id: e for e in events}
    started: list[str] = []
    for alert in alerts:
        event = by_id[alert.event_ids[0]]
        meta = rt.compiled["rules"][alert.rule_id]
        try:
            target: dict[str, Any] | None = (
                extract_target(meta["response"]["action"], event, rt.settings.region)
                if meta["response"]["action"] in ACTIONS
                else None
            )
        except TargetError:
            target = None  # Decide records why; here the target only names the run
        run = new_run(
            alert=alert,
            event=event,
            response=meta["response"],
            delivery=channel,
            t1=t1,
            t2=rt.aws.now(),
            resource=resource_label(alert, event, target),
            replay=replay,
        )
        if not rt.store.put_run(run["key"], run):
            continue  # the other door already brought this event in
        state = {
            "run": run,
            "event": event.model_dump(mode="json"),
            "alert": alert.model_dump(mode="json"),
        }
        try:
            rt.aws.client("stepfunctions").start_execution(
                stateMachineArn=rt.settings.state_machine_arn, name=run["run_id"], input=json.dumps(state)
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ExecutionAlreadyExists":
                rt.store.delete_run(run["key"])  # so that a retry can start it
                raise
        except Exception:
            rt.store.delete_run(run["key"])
            raise
        started.append(run["run_id"])
    return started


def _relevant(meta: Mapping[str, Any], envelope: Mapping[str, Any]) -> bool:
    """Would EventBridge have sent this event to the rule? Only then does a skipped rule matter."""
    return "pattern" in meta and matches(meta["pattern"], envelope)


def ingest_record(rt: Runtime, record: Mapping[str, Any]) -> list[str]:
    """One SQS message from an EventBridge rule. Returns the ids of the runs it started."""
    envelope = json.loads(record["body"])
    t1 = sent_time(record) or rt.aws.now()
    event = to_event(envelope)
    result = evaluate(event, rt.compiled, rt.context_for([event]), channel="regional")
    gaps = [s for s in result.skipped if _relevant(rt.compiled["rules"][s.rule_id], envelope)]
    for gap in gaps:
        log.warning("rule %s was not evaluated: %s", gap.rule_id, gap.reason)
        metrics.count(rt.aws, "RulesSkipped", Rule=gap.rule_id)
    replay = bool(envelope.get("replay-name"))
    return start_runs(rt, result.alerts, [event], channel="regional", t1=t1, replay=replay)


def handle_batch(rt: Runtime, batch: Mapping[str, Any]) -> dict[str, Any]:
    """An SQS batch. A message that fails is reported alone, so the rest are not retried with it."""
    failures = []
    for record in batch.get("Records", []):
        try:
            ingest_record(rt, record)
        except Exception:
            log.exception("could not ingest message %s", record.get("messageId"))
            failures.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failures}


def _fetch(client: Any, request: Mapping[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """All pages of one LookupEvents query, up to MAX_PAGES. The flag says some were left unread."""
    items: list[dict[str, Any]] = []
    token: str | None = None
    for _ in range(MAX_PAGES):
        reply = client.lookup_events(**request, **({"NextToken": token} if token else {}))
        items += reply.get("Events", [])
        token = reply.get("NextToken")
        if not token:
            return items, False
    return items, True


def poll_once(rt: Runtime) -> dict[str, Any]:
    """Read the global events from CloudTrail and start a run for each new alert. Returns a summary."""
    now = rt.aws.now()
    plan = poll_plan(rt.compiled)
    if not plan.needed:
        return {"polled": False}
    watermark = rt.store.get_watermark()
    start, end = poll_window(watermark, now)
    client = rt.aws.client("cloudtrail", plan.region)
    items: list[dict[str, Any]] = []
    truncated = False
    for request in lookup_requests(plan, start, end):
        page, cut = _fetch(client, request)
        items += page
        truncated = truncated or cut
    if truncated:
        metrics.count(rt.aws, "PollTruncated")
    events = to_events(items, skip_invalid=True)
    seen = rt.store.known([e.event_id for e in events])
    context = rt.context_for([e for e in events if e.event_id not in seen])
    result = evaluate_polled(items, rt.compiled, context, seen)
    started = start_runs(rt, result.evaluation.alerts, events, channel="global", t1=now)
    for skip in result.evaluation.skipped:
        log.warning("rule %s was not evaluated: %s", skip.rule_id, skip.reason)
        metrics.count(rt.aws, "RulesSkipped", Rule=skip.rule_id)
    # Remember the ids only after the runs exist: if this fails, the next poll sees the events again and the
    # conditional write on the run stops them from starting twice.
    rt.store.remember(result.new_ids, SEEN_TTL)
    # The watermark never trails the overlap's edge, so a quiet hour does not look like a gap next time.
    edge = now - DEFAULT_OVERLAP
    rt.store.set_watermark(max(result.newest, edge) if result.newest else edge)
    return {
        "polled": True,
        "window": [start.isoformat(), end.isoformat()],
        "fetched": result.fetched,
        "duplicates": result.duplicates,
        "alerts": len(result.evaluation.alerts),
        "started": started,
        "skipped_rules": sorted({s.rule_id for s in result.evaluation.skipped}),
        "truncated": truncated,
    }
