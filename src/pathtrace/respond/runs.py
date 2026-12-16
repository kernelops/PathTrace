"""A run: one alert on its way through the response workflow (phase N6).

Lambda-safe: standard library plus `pathtrace.schemas`.

The run document is what the workflow carries from step to step (`state["run"]`), what the table keeps
(`ALERT#...`), and, cut down to the fields of `dashboard.inputs.ResponseRun`, what `responses.json` shows.

Times are the five of plan section 12.2, stored as ISO 8601 text in UTC:

| Field | Meaning                                                        | Set by            |
|-------|----------------------------------------------------------------|-------------------|
| t0    | the event's own time (CloudTrail `eventTime`)                  | ingest            |
| t1    | the plane received it (SQS sent time, or the poll's own time)  | ingest, poll      |
| t2    | the alert was recorded: MTTD = t2 - t0                         | ingest, poll      |
| t3    | the action returned                                            | remediate_*       |
| t4    | the check passed: MTTR = t4 - t0                               | verify_action     |

Anything that came from the account (names, ARNs) is cut and stripped of control characters before it goes
into a log line or an email.
"""

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pathtrace.schemas import Alert, Event

MAX_TEXT = 200
# What `dashboard.inputs.ResponseRun` accepts. The rest of a run document is the plane's own bookkeeping.
RESPONSE_FIELDS = (
    "run_id",
    "rule_id",
    "severity",
    "resource",
    "action",
    "mode",
    "status",
    "delivery",
    "t0",
    "t1",
    "t2",
    "t3",
    "t4",
    "patch",
    "undo",
    "detail",
)
# Statuses a finished or waiting run can have. "received" is the plane's own and is not exported.
FINAL_STATUSES = ("done", "awaiting_approval", "approved", "denied", "failed", "undone")


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


def clean(text: Any, limit: int = MAX_TEXT) -> str:
    """Text from outside, safe to print: no control characters or line breaks, and not too long."""
    value = "".join(c if c.isprintable() else " " for c in str(text)).strip()
    return value if len(value) <= limit else value[: limit - 3] + "..."


def run_key(rule_id: str, event_id: str) -> str:
    """One run per (rule, event). The poller and EventBridge may both deliver an event; this is the key."""
    return f"{rule_id}:{event_id}"


def run_id(key: str) -> str:
    """Also the name of the Step Functions execution, which makes starting it twice harmless."""
    return "run-" + hashlib.sha256(key.encode()).hexdigest()[:24]


def resource_label(alert: Alert, event: Event, target: Mapping[str, Any] | None = None) -> str:
    """What to call the thing the run is about: the target's id, else the first resource, else the caller."""
    if target and target.get("label"):
        return clean(target["label"])
    if alert.resources:
        return clean(alert.resources[0])
    return clean(event.actor.arn or f"{event.api.service}:{event.api.operation}")


def new_run(
    *,
    alert: Alert,
    event: Event,
    response: Mapping[str, Any],
    delivery: str,
    t1: datetime,
    t2: datetime,
    resource: str,
    replay: bool = False,
) -> dict[str, Any]:
    """The run for one alert. `response` is the rule's `{"action", "mode"}` from the compiled rules."""
    key = run_key(alert.rule_id, alert.event_ids[0])
    return {
        "run_id": run_id(key),
        "key": key,
        "rule_id": alert.rule_id,
        "severity": alert.severity.value,
        "resource": resource,
        "action": response["action"],
        "mode": response["mode"],
        "status": "received",
        "delivery": delivery,
        "t0": iso(event.time),
        "t1": iso(t1),
        "t2": iso(t2),
        "t3": None,
        "t4": None,
        "detail": "",
        "replay": replay,
        "event_id": event.event_id,
    }


def finish(run: dict[str, Any], status: str, detail: str = "") -> dict[str, Any]:
    """A copy of the run with its final status. The detail is appended, never replaces what is there."""
    out = dict(run)
    out["status"] = status
    text = clean(detail, 400)
    if text:
        out["detail"] = f"{out['detail']}; {text}" if out.get("detail") else text
    return out


def to_response_run(run: Mapping[str, Any]) -> dict[str, Any]:
    """The run cut down to the fields `ResponseRun` knows, without the empty ones."""
    return {k: run[k] for k in RESPONSE_FIELDS if run.get(k) not in (None, "")}


def durations(run: Mapping[str, Any]) -> dict[str, float]:
    """MTTD and MTTR in seconds for the times the run has. Missing times leave the value out."""
    out: dict[str, float] = {}
    t0 = parse(run["t0"])
    if run.get("t2"):
        out["mttd"] = (parse(run["t2"]) - t0).total_seconds()
    if run.get("t4"):
        out["mttr"] = (parse(run["t4"]) - t0).total_seconds()
    return out
