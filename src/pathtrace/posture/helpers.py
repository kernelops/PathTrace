"""Small helpers shared by the posture checks: policy statements, public principals, ports, dates."""

import csv
import io
import json
from collections.abc import Iterable, Mapping
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"

# Condition keys that, when present, stop a "Principal: *" statement from meaning "anyone on the internet".
RESTRICTING_KEYS = frozenset(
    {
        "aws:sourcevpce",
        "aws:sourcevpc",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourceowner",
        "aws:userid",
        "aws:sourceorgid",
        "sts:externalid",
        "kms:calleraccount",
        "kms:viaservice",
    }
)

ALL_USERS_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def tags_dict(tags: Any) -> dict[str, str]:
    """`[{"Key": k, "Value": v}]` or already a dict, as a dict."""
    if isinstance(tags, Mapping):
        return {str(k): str(v) for k, v in tags.items()}
    return {str(t.get("Key")): str(t.get("Value")) for t in as_list(tags) if isinstance(t, Mapping)}


def statements(doc: Any) -> list[Mapping[str, Any]]:
    """The statements of a policy document given as a dict or a JSON string."""
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            return []
    if not isinstance(doc, Mapping):
        return []
    return [s for s in as_list(doc.get("Statement")) if isinstance(s, Mapping)]


def principal_values(statement: Mapping[str, Any]) -> list[str]:
    """The AWS principals of a statement. `"*"` and `{"AWS": "*"}` both give `["*"]`."""
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, Mapping):
        return [str(p) for p in as_list(principal.get("AWS"))]
    return []


def is_public_principal(statement: Mapping[str, Any]) -> bool:
    return "*" in principal_values(statement)


def condition_keys(statement: Mapping[str, Any]) -> dict[str, list[str]]:
    """Condition keys (lower-cased) mapped to the operators that use them."""
    found: dict[str, list[str]] = {}
    condition = statement.get("Condition")
    if isinstance(condition, Mapping):
        for operator, body in condition.items():
            if isinstance(body, Mapping):
                for key in body:
                    found.setdefault(str(key).lower(), []).append(str(operator))
    return found


def has_restricting_condition(statement: Mapping[str, Any], keys: Iterable[str] = RESTRICTING_KEYS) -> bool:
    """True when the statement's conditions narrow who can use it.

    `aws:SourceIp` counts only when it lists specific ranges: an `IpAddress` condition that
    allows 0.0.0.0/0 narrows nothing.
    """
    wanted = {k.lower() for k in keys}
    found = condition_keys(statement)
    if wanted & set(found):
        return True
    if "aws:sourceip" in found:
        body = statement["Condition"]
        for operator, values in body.items():
            if isinstance(values, Mapping):
                for key, value in values.items():
                    if str(key).lower() == "aws:sourceip" and operator.lower().startswith("ipaddress"):
                        return not any(str(v) in (WORLD_V4, WORLD_V6) for v in as_list(value))
    return False


def has_action(statement: Mapping[str, Any], *wanted: str) -> bool:
    """True when an `Action` entry (a name or a wildcard pattern) covers one of `wanted`, ignoring case.

    `has_action(s, "kms:*")` is true for `kms:*` and `*`, not for `kms:Decrypt`.
    """
    actions = [str(a).lower() for a in as_list(statement.get("Action"))]
    return any(fnmatchcase(target.lower(), pattern) for pattern in actions for target in wanted)


def world_cidrs(permission: Mapping[str, Any]) -> set[str]:
    cidrs = {r.get("CidrIp") for r in as_list(permission.get("IpRanges"))}
    cidrs |= {r.get("CidrIpv6") for r in as_list(permission.get("Ipv6Ranges"))}
    return {c for c in cidrs if c in (WORLD_V4, WORLD_V6)}


def port_covered(permission: Mapping[str, Any], port: int) -> bool:
    """A security group rule covers a port when it is for all protocols or its range includes it."""
    if permission.get("IpProtocol") == "-1":
        return True
    low, high = permission.get("FromPort"), permission.get("ToPort")
    return low is not None and high is not None and low <= port <= high


def credential_report(text: str) -> list[dict[str, str]]:
    """Rows of the IAM credential report (CSV text) as dicts."""
    return list(csv.DictReader(io.StringIO(text)))


def parse_time(value: str | None) -> datetime | None:
    """A credential-report timestamp, or None for "N/A", "no_information" and blanks."""
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    return datetime.fromisoformat(value)


def arn_account(arn: str | None) -> str | None:
    """The account id segment of an ARN, or None."""
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else None


def fallback_arn(region: str, service: str, resource: str, owner: str | None = None) -> str:
    """An ARN for resources whose `describe_*` call returns none. The account part is blank if unknown."""
    return f"arn:aws:{service}:{region}:{owner or ''}:{resource}"
