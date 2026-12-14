"""The replay set: what normal use looks like (phase S7, task S7.3; build.md Phase 8 step 4; plan 13.3 V3).

A fix that stops an attack by breaking the application is not a fix. The replay set is a list of
`(principal, action, resource)` tuples that legitimate users really do. The verifier checks each one with the
IAM evaluator before and after a patch; every tuple that was allowed must still be allowed.

Two sources, merged:

* **History.** Successful calls (no `errorCode`) found in CloudTrail events, by principals that are not
  attacker or test identities, reduced to unique tuples. Real activity, not a guess, defines "normal".
* **A hand-written list** (`labs/replay_manual.yaml`, owned by N7) for things the history may lack, for
  example "web-role reads `customer-data/app/*`". Names are resolved against the snapshot.

The size of the replay set is part of every verifier result. A small set makes V3 weak, and a reader should
see that. Tuples that the evaluator did not allow before the patch (a mistyped name, a call that history
recorded under a different role) are counted as not applicable instead of being checked.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from pathtrace.schemas import Event, Snapshot

MAX_ITEMS = 5000
_DATE_SUFFIX = re.compile(r"\d{8}(v\d+)?$")
# CloudTrail event names that are not the IAM action name.
_ACTION_NAMES = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "ListObjects"): "s3:ListBucket",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    ("s3", "HeadObject"): "s3:GetObject",
}
_IGNORED_ACTORS = ("AWSService", "AWSAccount", "Root", "Unknown")


@dataclass(frozen=True)
class ReplayItem:
    principal: str  # a name or an ARN; `resolve` turns names into ARNs
    action: str
    resource: str
    source: Literal["history", "manual"] = "manual"
    note: str | None = None


def action_of(event: Event) -> str:
    """The IAM action an API call needs, from CloudTrail's event source and name."""
    service = event.api.service.removesuffix(".amazonaws.com")
    name = _DATE_SUFFIX.sub("", event.api.operation)
    return _ACTION_NAMES.get((service, name), f"{service}:{name}")


def resource_of(event: Event) -> str:
    """The resource ARN of an event, from its resources or, for S3, from the request."""
    for arn in event.resources:
        if arn.startswith("arn:"):
            return arn
    request = event.request or {}
    bucket, key = request.get("bucketName"), request.get("key")
    if isinstance(bucket, str) and bucket:
        return f"arn:aws:s3:::{bucket}/{key}" if isinstance(key, str) and key else f"arn:aws:s3:::{bucket}"
    return "*"


def from_events(events: Iterable[Event], exclude: Iterable[str] = ()) -> list[ReplayItem]:
    """Unique tuples from the successful calls in `events`, leaving out the principals named in `exclude`.

    `exclude` takes names or ARNs of attacker, test and scanner identities.
    """
    skip = {e.lower() for e in exclude}
    seen: dict[tuple[str, str, str], ReplayItem] = {}
    for event in sorted(events, key=lambda e: (e.time, e.event_id)):
        actor = event.actor
        principal = actor.session_issuer or actor.arn
        if event.error is not None or not principal or actor.type in _IGNORED_ACTORS:
            continue
        if principal.lower() in skip or principal.rsplit("/", 1)[-1].lower() in skip:
            continue
        key = (principal, action_of(event), resource_of(event))
        if key not in seen and len(seen) < MAX_ITEMS:
            seen[key] = ReplayItem(*key, source="history")
    return list(seen.values())


def load_manual(path: str | Path) -> list[ReplayItem]:
    """Read a hand-written replay file: a list of `{principal, action, resource, note}`.

    The list sits under `actions:` (the layout of `labs/replay_manual.yaml`) or under `replay:`. An empty list
    is valid and gives an empty replay set. A principal may be a name, an ARN, or `role/name` and `user/name`.
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    rows = next((data[k] for k in ("actions", "replay") if isinstance(data, Mapping) and k in data), None)
    if not isinstance(rows, list):
        raise ValueError(f"{path}: expected an 'actions' list")
    items: list[ReplayItem] = []
    for n, row in enumerate(rows, 1):
        if not isinstance(row, Mapping) or not all(isinstance(row.get(k), str) and row[k] for k in _REQUIRED):
            raise ValueError(f"{path}: entry {n} needs principal, action and resource")
        items.append(ReplayItem(row["principal"], row["action"], row["resource"], "manual", row.get("note")))
    return items


_REQUIRED = ("principal", "action", "resource")


def merge(*sets: Iterable[ReplayItem]) -> list[ReplayItem]:
    """The union, keeping the first of any duplicates (so give the hand-written list first)."""
    seen: dict[tuple[str, str, str], ReplayItem] = {}
    for items in sets:
        for item in items:
            seen.setdefault((item.principal, item.action, item.resource), item)
    return list(seen.values())


def principal_arns(snapshot: Snapshot) -> dict[str, str]:
    """Every user and role in the snapshot, by name and by ARN, to the ARN."""
    details = (snapshot.services.get("iam") or {}).get("authorization_details") or {}
    arns: dict[str, str] = {}
    for list_key, name_key in (("UserDetailList", "UserName"), ("RoleDetailList", "RoleName")):
        for record in details.get(list_key) or []:
            arns.setdefault(record[name_key], record["Arn"])
            arns[record["Arn"]] = record["Arn"]
    return arns


def resolve(items: Sequence[ReplayItem], snapshot: Snapshot) -> tuple[list[ReplayItem], list[ReplayItem]]:
    """(items with ARN principals, items whose principal is not in the snapshot)."""
    arns = principal_arns(snapshot)
    known: list[ReplayItem] = []
    unknown: list[ReplayItem] = []
    for item in items:
        name = (
            item.principal.split("/", 1)[1]
            if item.principal.split("/", 1)[0] in ("role", "user")
            else item.principal
        )
        arn = arns.get(item.principal) or arns.get(name)
        if arn is None:
            unknown.append(item)
        else:
            known.append(ReplayItem(arn, item.action, item.resource, item.source, item.note))
    return known, unknown


def used_resources(items: Iterable[ReplayItem], principal_arn: str, action: str) -> list[str]:
    """Resources a principal is known to use with an action, in the order seen (for the baseline)."""
    found: dict[str, None] = {}
    for item in items:
        if item.principal == principal_arn and item.action.lower() == action.lower():
            found.setdefault(item.resource)
    return list(found)


def describe(item: ReplayItem) -> str:
    return f"{item.principal.rsplit('/', 1)[-1]} {item.action} on {item.resource}"


def as_dicts(items: Iterable[ReplayItem]) -> list[dict[str, Any]]:
    return [
        {
            "principal": i.principal,
            "action": i.action,
            "resource": i.resource,
            "source": i.source,
            "note": i.note,
        }
        for i in items
    ]
