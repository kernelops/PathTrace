"""What each rule's response means, and which part of an event it acts on (phase N6).

Lambda-safe: standard library plus `pathtrace.schemas` and `pathtrace.detect.predicates`.

A rule names a response as `{action, mode}` (`rules/detections/*.yml`). This module is the table behind the
action names:

* `ACTIONS`: the ten actions that have a remediation Lambda. Each one changes one thing, and `extract_target`
  says which thing, taken from the event. An event is hostile input (an attacker chooses names and ids), so
  every id is matched against the exact shape AWS uses before it is passed on, and an event from another
  region is refused.
* `MANUAL`: the eight actions that name a human job (decide if a read was legitimate) or need facts that the
  event does not carry (the previous policy version). The plane records and tells; it changes nothing.

An event that fits an action but not a safe target, for example `DeleteTrail` for `start_logging` (the trail
is gone, there is nothing to start), raises `TargetError`. The Decide step turns that into "record only".
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pathtrace.detect.predicates import world_admin_rules
from pathtrace.schemas import Event


class TargetError(ValueError):
    """The event does not name a target that this action can safely change."""


@dataclass(frozen=True)
class ActionSpec:
    name: str
    function: str  # logical id of the remediation Lambda in the SAM template
    op: str  # the operation name written in the undo record (patch DSL names where one exists)
    summary: str  # one sentence for the approval email


ACTIONS: dict[str, ActionSpec] = {
    spec.name: spec
    for spec in (
        ActionSpec(
            "revoke_sg_rule",
            "RemediateSgFn",
            "sg.revoke_ingress",
            "Revoke the security group rule that opens an admin port to the world",
        ),
        ActionSpec(
            "start_logging",
            "RemediateLoggingFn",
            "cloudtrail.start_logging",
            "Start CloudTrail logging again",
        ),
        ActionSpec(
            "reenable_public_access_block",
            "RemediateS3Fn",
            "s3.set_public_access_block",
            "Turn on all four S3 Block Public Access settings",
        ),
        ActionSpec(
            "disable_access_key",
            "RemediateAccessKeyFn",
            "iam.access_key.disable",
            "Make the new IAM access key inactive",
        ),
        ActionSpec(
            "detach_admin_policy",
            "RemediateAdminPolicyFn",
            "iam.policy.detach",
            "Detach the administrator policy",
        ),
        ActionSpec(
            "revoke_sessions",
            "RemediateSessionsFn",
            "iam.role.revoke_sessions",
            "Revoke the role's active sessions",
        ),
        ActionSpec(
            "unshare_snapshot",
            "RemediateSnapshotFn",
            "ebs.unshare_snapshot",
            "Remove the snapshot's public or cross-account sharing",
        ),
        ActionSpec(
            "cancel_key_deletion",
            "RemediateKmsFn",
            "kms.key.restore",
            "Cancel the key deletion and enable the key",
        ),
        ActionSpec(
            "enforce_imdsv2", "RemediateImdsFn", "ec2.require_imdsv2", "Require IMDSv2 on the instance"
        ),
        ActionSpec(
            "start_config_recorder",
            "RemediateConfigFn",
            "config.start_recorder",
            "Start the AWS Config recorder again",
        ),
    )
}

MANUAL: dict[str, str] = {
    "notify": "the rule only raises an alert",
    "rescore_paths": "the Correlate step raises the score of the path; there is nothing to change in AWS",
    "recreate_flow_logs": "the flow log settings are not in the event; recreate them with Terraform",
    "revert_policy_version": "the previous default version is not in the event; review it in IAM",
    "restore_trust": "the previous trust policy is not in the event; review it in IAM",
    "review_secret_read": "a person decides whether this read was legitimate",
    "review_function": "a person decides whether this function change was legitimate",
    "review_bulk_read": "a person decides whether this read burst was legitimate",
    "restore_auth": "the previous authorizer settings are not in the event; review them in API Gateway",
}

_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
_SGR_ID = re.compile(r"^sgr-[0-9a-f]{8,17}$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_TRAIL = re.compile(r"^(arn:aws:cloudtrail:[a-z0-9-]+:\d{12}:trail/)?[A-Za-z0-9._-]{3,128}$")
_IAM_NAME = re.compile(r"^[\w+=,.@-]{1,128}$")
_ACCESS_KEY = re.compile(r"^[A-Z0-9]{16,32}$")
_POLICY_ARN = re.compile(r"^arn:aws:iam::(aws|\d{12}):policy/[\w+=,.@/-]{1,512}$")
_ROLE_ARN = re.compile(r"^arn:aws:iam::\d{12}:role/((?:[\w+=,.@-]+/)*)([\w+=,.@-]{1,64})$")
_SNAPSHOT = re.compile(r"^snap-[0-9a-f]{8,17}$")
_ACCOUNT = re.compile(r"^\d{12}$")
_KEY_ID = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$")
_INSTANCE = re.compile(r"^i-[0-9a-f]{8,17}$")
_RECORDER = re.compile(r"^[\w.:/-]{1,256}$")
_ADMIN_POLICIES = ("/AdministratorAccess", "/IAMFullAccess")


def _ci(mapping: Any, *names: str) -> Any:
    """Look up a key ignoring case."""
    if not isinstance(mapping, Mapping):
        return None
    wanted = {n.lower() for n in names}
    return next((v for k, v in mapping.items() if str(k).lower() in wanted), None)


def _dig(obj: Any, *path: str) -> Any:
    for name in path:
        obj = _ci(obj, name)
    return obj


def _items(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, Mapping) and "items" in value:
        value = value["items"]
    return list(value) if isinstance(value, list) else [value]


def _need(value: Any, pattern: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise TargetError(f"the event has no valid {what}")
    return value


def _call(event: Event, service: str, *operations: str) -> None:
    if event.api.service != service or event.api.operation not in operations:
        raise TargetError(f"{event.api.operation} is not one this action can undo")


def _region(event: Event, home: str) -> None:
    if event.region not in (None, home):
        raise TargetError(f"the event was recorded in {event.region}, this plane works in {home}")


def _sg(event: Event, home: str) -> dict[str, Any]:
    _call(event, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules")
    _region(event, home)
    request = event.request or {}
    group = _ci(request, "groupId") or _dig(request, "ModifySecurityGroupRulesRequest", "GroupId")
    group_id = _need(group, _SG_ID, "security group id")
    rules = world_admin_rules(request)
    if not rules:
        raise TargetError("the event does not open an admin port to the world")
    ids: list[str] = []
    for item in _items(_dig(event.response, "securityGroupRuleSet")):
        if (found := _ci(item, "securityGroupRuleId")) is not None:
            ids.append(_need(found, _SGR_ID, "security group rule id"))
    for item in _items(_dig(request, "ModifySecurityGroupRulesRequest", "SecurityGroupRule")):
        if (found := _ci(item, "SecurityGroupRuleId")) is not None:
            ids.append(_need(found, _SGR_ID, "security group rule id"))
    return {
        "label": group_id,
        "group_id": group_id,
        "rule_ids": list(dict.fromkeys(ids)),
        "rules": [{"cidr": c, "protocol": str(p), "from": lo, "to": hi} for c, p, lo, hi in rules],
    }


def _trail(event: Event, home: str) -> dict[str, Any]:
    _call(event, "cloudtrail.amazonaws.com", "StopLogging")
    _region(event, home)
    name = _need(_ci(event.request, "name"), _TRAIL, "trail name")
    return {"label": name.rsplit("/", 1)[-1], "trail": name}


def _bucket(event: Event, home: str) -> dict[str, Any]:
    _call(
        event,
        "s3.amazonaws.com",
        "PutBucketPublicAccessBlock",
        "DeletePublicAccessBlock",
        "PutBucketPolicy",
        "PutBucketAcl",
    )
    _region(event, home)
    name = _need(_ci(event.request, "bucketName"), _BUCKET, "bucket name")
    return {"label": name, "bucket": name}


def _access_key(event: Event, home: str) -> dict[str, Any]:
    _call(event, "iam.amazonaws.com", "CreateAccessKey")
    key = _dig(event.response, "accessKey")
    user = _need(_ci(key, "userName") or _ci(event.request, "userName"), _IAM_NAME, "user name")
    key_id = _need(_ci(key, "accessKeyId"), _ACCESS_KEY, "access key id")
    return {"label": f"{user}/{key_id}", "user": user, "access_key_id": key_id}


def _admin_policy(event: Event, home: str) -> dict[str, Any]:
    kinds = {"AttachUserPolicy": "user", "AttachRolePolicy": "role", "AttachGroupPolicy": "group"}
    _call(event, "iam.amazonaws.com", *kinds)
    kind = kinds[event.api.operation]
    name = _need(_ci(event.request, f"{kind}Name"), _IAM_NAME, f"{kind} name")
    arn = _need(_ci(event.request, "policyArn"), _POLICY_ARN, "policy ARN")
    if not arn.endswith(_ADMIN_POLICIES):
        raise TargetError("only an administrator policy is detached automatically")
    return {"label": f"{kind}/{name}", "kind": kind, "name": name, "policy_arn": arn}


def _sessions(event: Event, home: str) -> dict[str, Any]:
    arn = event.actor.session_issuer
    match = _ROLE_ARN.fullmatch(arn or "")
    if event.actor.type != "AssumedRole" or not match:
        raise TargetError("the caller is not a role session")
    return {"label": match.group(2), "role": match.group(2), "role_arn": arn}


def _snapshot(event: Event, home: str) -> dict[str, Any]:
    _call(event, "ec2.amazonaws.com", "ModifySnapshotAttribute")
    _region(event, home)
    snapshot = _need(_ci(event.request, "snapshotId"), _SNAPSHOT, "snapshot id")
    added = _items(_dig(event.request, "createVolumePermission", "add"))
    users = [_need(u, _ACCOUNT, "account id") for item in added if (u := _ci(item, "userId")) is not None]
    return {"label": snapshot, "snapshot_id": snapshot, "user_ids": list(dict.fromkeys(users))}


def _key(event: Event, home: str) -> dict[str, Any]:
    _call(event, "kms.amazonaws.com", "DisableKey", "ScheduleKeyDeletion")
    _region(event, home)
    value = _ci(event.request, "keyId")
    key_id = _need(value.rsplit("/", 1)[-1] if isinstance(value, str) else value, _KEY_ID, "key id")
    days = _ci(event.request, "pendingWindowInDays")
    window = days if isinstance(days, int) and 7 <= days <= 30 else 7
    return {"label": key_id, "key_id": key_id, "pending_days": window}


def _instance(event: Event, home: str) -> dict[str, Any]:
    _call(event, "ec2.amazonaws.com", "ModifyInstanceMetadataOptions")
    _region(event, home)
    instance = _need(_ci(event.request, "instanceId"), _INSTANCE, "instance id")
    return {"label": instance, "instance_id": instance}


def _recorder(event: Event, home: str) -> dict[str, Any]:
    _call(event, "config.amazonaws.com", "StopConfigurationRecorder")
    _region(event, home)
    name = _need(_ci(event.request, "configurationRecorderName"), _RECORDER, "recorder name")
    return {"label": name, "recorder": name}


_EXTRACTORS = {
    "revoke_sg_rule": _sg,
    "start_logging": _trail,
    "reenable_public_access_block": _bucket,
    "disable_access_key": _access_key,
    "detach_admin_policy": _admin_policy,
    "revoke_sessions": _sessions,
    "unshare_snapshot": _snapshot,
    "cancel_key_deletion": _key,
    "enforce_imdsv2": _instance,
    "start_config_recorder": _recorder,
}
assert set(_EXTRACTORS) == set(ACTIONS)  # noqa: S101 - a table that drifts from the registry is a bug


def extract_target(action: str, event: Event, home_region: str) -> dict[str, Any]:
    """The one thing this action will change, from the event. Raises `TargetError` when it is not safe."""
    if action not in _EXTRACTORS:
        raise TargetError(f"{action} has no remediation")
    return _EXTRACTORS[action](event, home_region)
