"""CloudTrail and EventBridge records to the `Event` schema (plan section 7.2).

Lambda-safe (phase S2): this module imports only the standard library and `pathtrace.schemas`.

Accepted input shapes, all handled by `to_event`:

* a CloudTrail record, as found in a log file in S3 (`{"Records": [...]}` holds many of them);
* an EventBridge envelope (`detail-type` "AWS API Call via CloudTrail"), whose `detail` is the same record;
* one item from CloudTrail `LookupEvents`, whose `CloudTrailEvent` field holds the record as a JSON string.

Everything that came from outside the platform is flagged untrusted, so later stages quote it
instead of obeying it. See `Event.UNTRUSTED_FIELDS`.
"""

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import ValidationError

from pathtrace.schemas import Actor, Api, ErrorInfo, Event
from pathtrace.schemas.event import REGION_PATTERN

# Identity types whose ARN ends in a name the caller chose (a session name or a federated user name).
_CALLER_NAMED = frozenset({"AssumedRole", "FederatedUser", "WebIdentityUser", "SAMLUser"})


class NormaliseError(ValueError):
    """The record is not a CloudTrail API record, or is missing something an Event needs."""


def _unwrap(record: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any] | None]:
    """Return (the CloudTrail record, the EventBridge envelope around it or None)."""
    wrapped = record.get("CloudTrailEvent")
    if isinstance(wrapped, str):  # LookupEvents item
        try:
            inner = json.loads(wrapped)
        except json.JSONDecodeError as exc:
            raise NormaliseError(f"CloudTrailEvent is not valid JSON: {exc}") from exc
        if not isinstance(inner, dict):
            raise NormaliseError("CloudTrailEvent is not a JSON object")
        return inner, None
    detail = record.get("detail")
    if "detail-type" in record and isinstance(detail, Mapping):  # EventBridge envelope
        return detail, record
    return record, None


def _object(value: Any) -> dict[str, Any] | None:
    """requestParameters and responseElements are objects or null. Keep anything else rather than lose it."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    return {"_raw": value}


def _resources(record: Mapping[str, Any], envelope: Mapping[str, Any] | None) -> list[str]:
    arns: list[str] = []
    for item in record.get("resources") or []:
        if isinstance(item, Mapping) and item.get("ARN"):
            arns.append(str(item["ARN"]))
    for item in (envelope or {}).get("resources") or []:  # the envelope lists plain ARN strings
        if isinstance(item, str):
            arns.append(item)
    return list(dict.fromkeys(arns))  # drop repeats, keep order


def _region(record: Mapping[str, Any], envelope: Mapping[str, Any] | None) -> str | None:
    """The region the call was recorded in. Anything that is not shaped like a region name is dropped."""
    for value in (record.get("awsRegion"), (envelope or {}).get("region")):
        if isinstance(value, str) and re.fullmatch(REGION_PATTERN, value):
            return value
    return None


def to_event(record: Mapping[str, Any]) -> Event:
    """Normalise one record. Raises `NormaliseError` when it cannot be turned into an Event."""
    rec, envelope = _unwrap(record)

    event_id = rec.get("eventID")
    if not event_id:
        raise NormaliseError("record has no eventID, so it is not a CloudTrail API record")
    source, name = rec.get("eventSource"), rec.get("eventName")
    if not source or not name:
        raise NormaliseError(f"event {event_id} has no eventSource or eventName")
    when = rec.get("eventTime") or (envelope or {}).get("time")
    if not when:
        raise NormaliseError(f"event {event_id} has no eventTime")

    ident = rec.get("userIdentity") or {}
    issuer = ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    actor = Actor(
        type=ident.get("type") or "Unknown",
        arn=ident.get("arn"),
        access_key=ident.get("accessKeyId"),
        session_issuer=issuer,
    )

    error = None
    if rec.get("errorCode") or rec.get("errorMessage"):
        error = ErrorInfo(code=rec.get("errorCode"), message=rec.get("errorMessage"))

    try:
        return Event(
            event_id=str(event_id),
            time=when,
            region=_region(rec, envelope),
            actor=actor,
            api=Api(service=source, operation=name),
            src_ip=rec.get("sourceIPAddress"),
            user_agent=rec.get("userAgent"),
            request=_object(rec.get("requestParameters")),
            response=_object(rec.get("responseElements")),
            additional=_object(rec.get("additionalEventData")),
            error=error,
            resources=_resources(rec, envelope),
            untrusted_fields=["actor.arn"] if actor.type in _CALLER_NAMED else [],
        )
    except ValidationError as exc:
        raise NormaliseError(f"event {event_id} is not valid: {exc.errors()[0]['msg']}") from exc


def to_events(
    source: Mapping[str, Any] | Iterable[Mapping[str, Any]], *, skip_invalid: bool = False
) -> list[Event]:
    """Normalise a CloudTrail log file (`{"Records": [...]}`), a list of records, or one record.

    With `skip_invalid=True`, records that are not API records are dropped instead of raising.
    """
    if isinstance(source, Mapping):
        records: Iterable[Mapping[str, Any]] = source["Records"] if "Records" in source else [source]
    else:
        records = source
    events: list[Event] = []
    for record in records:
        try:
            events.append(to_event(record))
        except NormaliseError:
            if not skip_invalid:
                raise
    return events
