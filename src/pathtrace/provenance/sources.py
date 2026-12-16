"""Evidence sources: where the resolver gets the events that changed a resource.

One offline source for tests and the demo (InMemoryEvidenceSource), and three live ones that read
the telemetry N3 set up: Athena over the S3 trail, CloudTrail LookupEvents, and AWS Config history.
CompositeEvidenceSource tries them in order and merges the results.

Only this module talks to AWS; the resolver and edge_events stay pure.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from pathtrace.schemas import Actor, Api, Event, TimeWindow


# ---------------------------------------------------------------------------
# Offline: events from a list in memory (tests) or a JSON file (demo).
# ---------------------------------------------------------------------------
class InMemoryEvidenceSource:
    name = "cloudtrail-s3"

    def __init__(self, events: Sequence[Event], window: TimeWindow | None = None) -> None:
        self._events = list(events)
        self._window = window

    def window(self) -> TimeWindow | None:
        return self._window

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        names = set(event_names)
        hits = [e for e in self._events if e.api.operation in names and window.start <= e.time < window.end]
        return sorted(hits, key=lambda e: e.time)

    @classmethod
    def from_file(cls, path: str) -> InMemoryEvidenceSource:
        """Load events from a JSON file. Accepts already-normalised Event objects, or raw
        CloudTrail / EventBridge records (normalised here with the shared normaliser)."""
        from pathtrace.normalise import to_event

        raw = json.loads(open(path, encoding="utf-8").read())
        items = raw.get("events", raw) if isinstance(raw, dict) else raw
        events: list[Event] = []
        for item in items:
            if isinstance(item, dict) and "event_id" in item and "api" in item:
                events.append(Event.model_validate(item))  # already normalised
            else:
                try:
                    events.append(to_event(item))  # raw CloudTrail or EventBridge record
                except Exception:  # noqa: BLE001, S112 - skip a record we cannot normalise
                    continue
        return cls(events)


# ---------------------------------------------------------------------------
# Live: CloudTrail LookupEvents (last 90 days, management events, throttled ~2/s).
# ---------------------------------------------------------------------------
class LookupEventsSource:
    name = "cloudtrail-lookup"

    def __init__(self, session: Any, region: str) -> None:
        self._ct = session.client("cloudtrail", region_name=region)

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        out: list[Event] = []
        seen: set[str] = set()
        for name in event_names:
            try:
                paginator = self._ct.get_paginator("lookup_events")
                pages = paginator.paginate(
                    LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                    StartTime=window.start,
                    EndTime=window.end,
                )
                for page in pages:
                    for row in page.get("Events", []):
                        ev = _from_cloudtrail(json.loads(row["CloudTrailEvent"]))
                        if ev and ev.event_id not in seen and (not resource or _touches(ev, resource)):
                            seen.add(ev.event_id)
                            out.append(ev)
                time.sleep(0.5)  # stay under the LookupEvents rate limit
            except Exception:  # noqa: BLE001, S112 - one event name failing must not lose the others
                continue
        return sorted(out, key=lambda e: e.time)


# ---------------------------------------------------------------------------
# Live: Athena over the CloudTrail S3 table (full history since the trail started).
# ---------------------------------------------------------------------------
class AthenaEvidenceSource:
    name = "cloudtrail-s3"

    def __init__(
        self, session: Any, region: str, workgroup: str = "pathtrace", database: str = "pathtrace"
    ) -> None:
        self._athena = session.client("athena", region_name=region)
        self._workgroup = workgroup
        self._database = database
        self._region = region

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        names = ", ".join("'" + n.replace("'", "") + "'" for n in event_names)
        start_day = window.start.strftime("%Y/%m/%d")
        end_day = window.end.strftime("%Y/%m/%d")
        columns = (
            "SELECT eventid, eventtime, eventname, eventsource, useridentity.arn AS actor, "
            "useridentity.type AS actor_type, useridentity.accesskeyid AS access_key, "
            "sourceipaddress, useragent, requestparameters, responseelements, resources "
            "FROM cloudtrail_logs "
        )
        # names come from our own fixed EVENT lists and the days from datetime, not user input.
        where = f"WHERE date BETWEEN '{start_day}' AND '{end_day}' AND eventname IN ({names})"  # noqa: S608
        query = columns + where
        rows = self._run(query)
        out = [_from_athena_row(r) for r in rows]
        out = [e for e in out if e and (not resource or _touches(e, resource))]
        return sorted(out, key=lambda e: e.time)

    def _run(self, query: str) -> list[dict[str, str]]:
        start = self._athena.start_query_execution(
            QueryString=query,
            WorkGroup=self._workgroup,
            QueryExecutionContext={"Database": self._database},
        )
        qid = start["QueryExecutionId"]
        for _ in range(60):
            state = self._athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"][
                "State"
            ]
            if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
                break
            time.sleep(1)
        if state != "SUCCEEDED":
            return []
        results = self._athena.get_query_results(QueryExecutionId=qid)
        rows = results.get("ResultSet", {}).get("Rows", [])
        if not rows:
            return []
        header = [c.get("VarCharValue") for c in rows[0]["Data"]]
        out = []
        for row in rows[1:]:
            values = [c.get("VarCharValue") for c in row["Data"]]
            out.append(dict(zip(header, values, strict=False)))
        return out


# ---------------------------------------------------------------------------
# Live: AWS Config configuration history (fallback for changes older than the trail).
# ---------------------------------------------------------------------------
_CONFIG_TYPE = {
    "sg": "AWS::EC2::SecurityGroup",
    "ec2": "AWS::EC2::Instance",
    "role": "AWS::IAM::Role",
    "s3": "AWS::S3::Bucket",
}


class ConfigEvidenceSource:
    name = "config"

    def __init__(self, session: Any, region: str) -> None:
        self._config = session.client("config", region_name=region)

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        # Config history is keyed by resource id/type, not event name; we return the related
        # CloudTrail events it records, filtered to the names asked for.
        return []  # implemented when the Config window is used in E3; returns nothing by default


# ---------------------------------------------------------------------------
# Composite: Athena first (full history), then LookupEvents (recent), then Config (fallback).
# ---------------------------------------------------------------------------
class CompositeEvidenceSource:
    def __init__(self, *sources: Any) -> None:
        self._sources = sources
        self.name = sources[0].name if sources else "cloudtrail-s3"

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        seen: set[str] = set()
        out: list[Event] = []
        for src in self._sources:
            try:
                for ev in src.events_for(resource, event_names, window):
                    if ev.event_id not in seen:
                        seen.add(ev.event_id)
                        out.append(ev)
            except Exception:  # noqa: BLE001, S112 - a source being unavailable must not stop the others
                continue
        return sorted(out, key=lambda e: e.time)


# ---------------------------------------------------------------------------
# helpers: turn raw CloudTrail / Athena rows into the Event schema
# ---------------------------------------------------------------------------
def _touches(event: Event, needle: str) -> bool:
    if any(needle in arn for arn in event.resources):
        return True
    text = json.dumps([event.request, event.response], default=str)
    return needle in text


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _from_cloudtrail(record: dict[str, Any]) -> Event | None:
    t = _parse_time(record.get("eventTime"))
    if not record.get("eventID") or t is None:
        return None
    ui = record.get("userIdentity") or {}
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    resources = [r.get("ARN") for r in record.get("resources") or [] if r.get("ARN")]
    return Event(
        event_id=record["eventID"],
        time=t,
        actor=Actor(
            type=ui.get("type", "Unknown"),
            arn=ui.get("arn"),
            access_key=ui.get("accessKeyId"),
            session_issuer=issuer.get("arn"),
        ),
        api=Api(service=record.get("eventSource", ""), operation=record.get("eventName", "")),
        src_ip=record.get("sourceIPAddress"),
        user_agent=record.get("userAgent"),
        request=record.get("requestParameters"),
        response=record.get("responseElements"),
        additional=record.get("additionalEventData"),
        resources=resources,
    )


def _from_athena_row(row: dict[str, str]) -> Event | None:
    t = _parse_time(row.get("eventtime"))
    if not row.get("eventid") or t is None:
        return None

    def _load(name: str) -> dict[str, Any] | None:
        raw = row.get(name)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return None

    resources = []
    parsed = _load("resources")
    if isinstance(parsed, list):
        resources = [r.get("arn") or r.get("ARN") for r in parsed if isinstance(r, dict)]
        resources = [r for r in resources if r]
    return Event(
        event_id=row["eventid"],
        time=t,
        actor=Actor(
            type=row.get("actor_type") or "Unknown",
            arn=row.get("actor"),
            access_key=row.get("access_key"),
        ),
        api=Api(service=row.get("eventsource", ""), operation=row.get("eventname", "")),
        src_ip=row.get("sourceipaddress"),
        user_agent=row.get("useragent"),
        request=_load("requestparameters"),
        response=_load("responseelements"),
        resources=resources,
    )
