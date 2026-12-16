"""The ten allowlisted remediations of the response plane (phase N6; docs/build.md Phase 6, step 6).

Lambda-safe: standard library, boto3 and the response plane's own modules.

Each remediation changes one kind of thing and knows five things about it:

    before(target, aws)         read the live state; refuse (raise `Skipped`) when the resource is out of
                                scope or already in the wanted state. What it returns is the undo data.
    apply(target, before, aws)  make the one change. Returns what the check needs.
    verify(...)                 read the state again. Returns None when the change took effect, else a reason.
    undo(target, before, aws)   put `before` back.

`run_remediation` wraps them with the safeguards, in this order, and stops at the first that says no:

1. scope: only a resource tagged `pathtrace:scope` with an allowed value, or an IAM user or role under the lab
   path, is touched. The Lambda's own IAM policy says the same (defence in depth: this check can have a bug,
   the policy cannot be talked out of it);
2. cooldown: the same action on the same resource at most once per cooldown period;
3. action cap: at most N automatic changes per hour in the whole account;
4. the undo record is written, and only then does the change happen.

A change that raises leaves its cooldown in place, so a failing action is not retried in a loop.
"""

import json
from collections.abc import Mapping
from typing import Any

from botocore.exceptions import ClientError

from pathtrace.detect.predicates import world_admin_rules
from pathtrace.respond.actions import ACTIONS
from pathtrace.respond.clients import Aws
from pathtrace.respond.runs import clean, iso
from pathtrace.respond.store import Store
from pathtrace.schemas import UndoRecord

Doc = Mapping[str, Any]
SCOPE_TAG = "pathtrace:scope"
REVOKE_POLICY = "pt-revoke-sessions"
_GONE = {
    "InvalidGroup.NotFound",
    "InvalidInstanceID.NotFound",
    "InvalidSnapshot.NotFound",
    "NoSuchBucket",
    "NoSuchEntity",
    "NotFoundException",
    "TrailNotFoundException",
    "NoSuchConfigurationRecorderException",
}


class Skipped(Exception):  # noqa: N818 - not an error: the plane chose to leave this alone
    """The remediation did not run, and the reason is not a failure."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class VerificationFailed(Exception):  # noqa: N818
    """The change was made and the live state does not show it."""


def _tags(listed: Any, key: str = "Key", value: str = "Value") -> dict[str, str]:
    return {t[key]: t[value] for t in listed or [] if key in t and value in t}


def _in_scope(tags: Mapping[str, str], aws: Aws) -> None:
    found = tags.get(SCOPE_TAG)
    if found not in aws.scopes:
        raise Skipped(f"out of scope: {SCOPE_TAG} is {found!r}, not one of {list(aws.scopes)}")


def _in_lab_path(path: str, aws: Aws, what: str) -> None:
    if not path.startswith(aws.settings.lab_iam_path):
        raise Skipped(f"out of scope: {what} is not under {aws.settings.lab_iam_path}")


def _code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


class Remediation:
    action: str

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        raise NotImplementedError

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        raise NotImplementedError

    def verify(
        self, target: Mapping[str, Any], before: Mapping[str, Any], after: Mapping[str, Any], aws: Aws
    ) -> str | None:
        raise NotImplementedError

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        raise NotImplementedError


# ---------- ec2: security group, snapshot, instance ----------


class RevokeSgRule(Remediation):
    action = "revoke_sg_rule"

    @staticmethod
    def _live(group_id: str, aws: Aws) -> list[dict[str, Any]]:
        reply = aws.client("ec2").describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [group_id]}]
        )
        return [r for r in reply["SecurityGroupRules"] if not r.get("IsEgress")]

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        group_id = target["group_id"]
        group = aws.client("ec2").describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        _in_scope(_tags(group.get("Tags")), aws)
        added = {(r["cidr"], r["protocol"], str(r["from"]), str(r["to"])) for r in target["rules"]}
        chosen = []
        for rule in self._live(group_id, aws):
            cidr = rule.get("CidrIpv4") or rule.get("CidrIpv6")
            as_request = {
                "ipProtocol": rule.get("IpProtocol"),
                "fromPort": rule.get("FromPort"),
                "toPort": rule.get("ToPort"),
                "cidrIp": rule.get("CidrIpv4"),
                "cidrIpv6": rule.get("CidrIpv6"),
            }
            if not world_admin_rules(as_request):  # never revoke anything that is not open to the world
                continue
            same_id = rule["SecurityGroupRuleId"] in target["rule_ids"]
            same_rule = (
                cidr,
                rule.get("IpProtocol"),
                str(rule.get("FromPort")),
                str(rule.get("ToPort")),
            ) in added
            if same_id or (not target["rule_ids"] and same_rule):
                chosen.append(
                    {
                        "id": rule["SecurityGroupRuleId"],
                        "cidr": cidr,
                        "protocol": rule.get("IpProtocol"),
                        "from": rule.get("FromPort"),
                        "to": rule.get("ToPort"),
                        "description": rule.get("Description") or "",
                    }
                )
        if not chosen:
            raise Skipped("the rule is already gone")
        return {"group_id": group_id, "rules": chosen}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        ids = [r["id"] for r in before["rules"]]
        aws.client("ec2").revoke_security_group_ingress(GroupId=before["group_id"], SecurityGroupRuleIds=ids)
        return {"revoked": ids}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        left = {r["SecurityGroupRuleId"] for r in self._live(before["group_id"], aws)}
        still = sorted(set(after["revoked"]) & left)
        return f"rules still present: {still}" if still else None

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        for rule in before["rules"]:
            permission: dict[str, Any] = {"IpProtocol": rule["protocol"]}
            if rule["from"] is not None and rule["from"] != -1:
                permission.update(FromPort=rule["from"], ToPort=rule["to"])
            key, field = ("Ipv6Ranges", "CidrIpv6") if ":" in str(rule["cidr"]) else ("IpRanges", "CidrIp")
            entry = {
                field: rule["cidr"],
                **({"Description": rule["description"]} if rule["description"] else {}),
            }
            permission[key] = [entry]
            aws.client("ec2").authorize_security_group_ingress(
                GroupId=before["group_id"], IpPermissions=[permission]
            )


class UnshareSnapshot(Remediation):
    action = "unshare_snapshot"

    @staticmethod
    def _shared(snapshot_id: str, aws: Aws) -> tuple[bool, set[str]]:
        reply = aws.client("ec2").describe_snapshot_attribute(
            SnapshotId=snapshot_id, Attribute="createVolumePermission"
        )
        grants = reply.get("CreateVolumePermissions", [])
        return any(g.get("Group") == "all" for g in grants), {g["UserId"] for g in grants if "UserId" in g}

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        snapshot_id = target["snapshot_id"]
        snapshot = aws.client("ec2").describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
        _in_scope(_tags(snapshot.get("Tags")), aws)
        public, users = self._shared(snapshot_id, aws)
        remove_users = sorted(users & set(target["user_ids"]))
        if not public and not remove_users:
            raise Skipped("the snapshot is not shared any more")
        return {"snapshot_id": snapshot_id, "public": public, "user_ids": remove_users}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        args: dict[str, Any] = {
            "SnapshotId": before["snapshot_id"],
            "Attribute": "createVolumePermission",
            "OperationType": "remove",
        }
        if before["public"]:
            args["GroupNames"] = ["all"]
        if before["user_ids"]:
            args["UserIds"] = before["user_ids"]
        aws.client("ec2").modify_snapshot_attribute(**args)
        return {"removed_public": before["public"], "removed_users": before["user_ids"]}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        public, users = self._shared(before["snapshot_id"], aws)
        if before["public"] and public:
            return "the snapshot is still public"
        left = sorted(users & set(before["user_ids"]))
        return f"still shared with {left}" if left else None

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        args: dict[str, Any] = {
            "SnapshotId": before["snapshot_id"],
            "Attribute": "createVolumePermission",
            "OperationType": "add",
        }
        if before["public"]:
            args["GroupNames"] = ["all"]
        if before["user_ids"]:
            args["UserIds"] = before["user_ids"]
        aws.client("ec2").modify_snapshot_attribute(**args)


class EnforceImdsv2(Remediation):
    action = "enforce_imdsv2"

    @staticmethod
    def _instance(instance_id: str, aws: Aws) -> dict[str, Any]:
        reply = aws.client("ec2").describe_instances(InstanceIds=[instance_id])
        found: dict[str, Any] = reply["Reservations"][0]["Instances"][0]
        return found

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        instance = self._instance(target["instance_id"], aws)
        _in_scope(_tags(instance.get("Tags")), aws)
        tokens = instance.get("MetadataOptions", {}).get("HttpTokens", "optional")
        if tokens == "required":
            raise Skipped("the instance already requires IMDSv2")
        return {"instance_id": target["instance_id"], "http_tokens": tokens}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        aws.client("ec2").modify_instance_metadata_options(
            InstanceId=before["instance_id"], HttpTokens="required"
        )
        return {"http_tokens": "required"}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        tokens = self._instance(before["instance_id"], aws).get("MetadataOptions", {}).get("HttpTokens")
        return None if tokens == "required" else f"HttpTokens is {tokens!r}"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        aws.client("ec2").modify_instance_metadata_options(
            InstanceId=before["instance_id"], HttpTokens=before["http_tokens"]
        )


# ---------- cloudtrail, config, s3, kms ----------


class StartLogging(Remediation):
    action = "start_logging"

    @staticmethod
    def _logging(trail: str, aws: Aws) -> bool:
        return bool(aws.client("cloudtrail").get_trail_status(Name=trail).get("IsLogging"))

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        client = aws.client("cloudtrail")
        trails = client.describe_trails(trailNameList=[target["trail"]])["trailList"]
        if not trails:
            raise Skipped("the trail does not exist")
        tags = client.list_tags(ResourceIdList=[trails[0]["TrailARN"]])["ResourceTagList"]
        _in_scope(_tags(tags[0]["TagsList"] if tags else []), aws)
        if self._logging(target["trail"], aws):
            raise Skipped("the trail is already logging")
        return {"trail": target["trail"], "was_logging": False}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        aws.client("cloudtrail").start_logging(Name=before["trail"])
        return {"logging": True}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        return None if self._logging(before["trail"], aws) else "the trail is not logging"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        aws.client("cloudtrail").stop_logging(Name=before["trail"])


class StartConfigRecorder(Remediation):
    action = "start_config_recorder"

    @staticmethod
    def _recording(name: str, aws: Aws) -> bool | None:
        reply = aws.client("config").describe_configuration_recorder_status(ConfigurationRecorderNames=[name])
        statuses = reply.get("ConfigurationRecordersStatus", [])
        return bool(statuses[0].get("recording")) if statuses else None

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        name = target["recorder"]
        if not name.startswith(
            aws.settings.name_prefix
        ):  # recorders cannot be tagged, so the name is the scope
            raise Skipped(f"out of scope: the recorder name does not start with {aws.settings.name_prefix!r}")
        recording = self._recording(name, aws)
        if recording is None:
            raise Skipped("the recorder does not exist")
        if recording:
            raise Skipped("the recorder is already recording")
        return {"recorder": name, "was_recording": False}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        aws.client("config").start_configuration_recorder(ConfigurationRecorderName=before["recorder"])
        return {"recording": True}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        return None if self._recording(before["recorder"], aws) else "the recorder is not recording"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        aws.client("config").stop_configuration_recorder(ConfigurationRecorderName=before["recorder"])


_BPA = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


class ReenablePublicAccessBlock(Remediation):
    action = "reenable_public_access_block"

    @staticmethod
    def _current(bucket: str, aws: Aws) -> dict[str, bool] | None:
        try:
            config = aws.client("s3").get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if _code(exc) == "NoSuchPublicAccessBlockConfiguration":
                return None
            raise
        return {flag: bool(config.get(flag)) for flag in _BPA}

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        bucket = target["bucket"]
        try:
            tags = _tags(aws.client("s3").get_bucket_tagging(Bucket=bucket)["TagSet"])
        except ClientError as exc:
            if _code(exc) != "NoSuchTagSet":
                raise
            tags = {}
        _in_scope(tags, aws)
        current = self._current(bucket, aws)
        if current is not None and all(current.values()):
            raise Skipped("all four Block Public Access settings are already on")
        return {"bucket": bucket, "config": current}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        wanted = dict.fromkeys(_BPA, True)
        aws.client("s3").put_public_access_block(
            Bucket=before["bucket"], PublicAccessBlockConfiguration=wanted
        )
        return {"config": wanted}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        current = self._current(before["bucket"], aws)
        return None if current and all(current.values()) else f"Block Public Access is {current}"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        if before["config"] is None:
            aws.client("s3").delete_public_access_block(Bucket=before["bucket"])
        else:
            aws.client("s3").put_public_access_block(
                Bucket=before["bucket"], PublicAccessBlockConfiguration=before["config"]
            )


class RestoreKmsKey(Remediation):
    action = "cancel_key_deletion"

    @staticmethod
    def _state(key_id: str, aws: Aws) -> str:
        return str(aws.client("kms").describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"])

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        key_id = target["key_id"]
        tags = _tags(aws.client("kms").list_resource_tags(KeyId=key_id)["Tags"], "TagKey", "TagValue")
        _in_scope(tags, aws)
        state = self._state(key_id, aws)
        if state == "Enabled":
            raise Skipped("the key is already enabled")
        if state not in ("Disabled", "PendingDeletion"):
            raise Skipped(f"the key is {state}, which this action does not change")
        return {"key_id": key_id, "state": state, "pending_days": target["pending_days"]}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        kms = aws.client("kms")
        if before["state"] == "PendingDeletion":
            kms.cancel_key_deletion(KeyId=before["key_id"])  # leaves the key disabled
        kms.enable_key(KeyId=before["key_id"])
        return {"state": "Enabled"}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        state = self._state(before["key_id"], aws)
        return None if state == "Enabled" else f"the key is {state}"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        kms = aws.client("kms")
        kms.disable_key(KeyId=before["key_id"])
        if before["state"] == "PendingDeletion":
            kms.schedule_key_deletion(KeyId=before["key_id"], PendingWindowInDays=before["pending_days"])


# ---------- iam ----------


class DisableAccessKey(Remediation):
    action = "disable_access_key"

    @staticmethod
    def _status(user: str, key_id: str, aws: Aws) -> str | None:
        keys = aws.client("iam").list_access_keys(UserName=user)["AccessKeyMetadata"]
        return next((k["Status"] for k in keys if k["AccessKeyId"] == key_id), None)

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        user = aws.client("iam").get_user(UserName=target["user"])["User"]
        _in_lab_path(user.get("Path", ""), aws, f"user {target['user']}")
        status = self._status(target["user"], target["access_key_id"], aws)
        if status is None:
            raise Skipped("the access key does not exist")
        if status == "Inactive":
            raise Skipped("the access key is already inactive")
        return {"user": target["user"], "access_key_id": target["access_key_id"], "status": status}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        aws.client("iam").update_access_key(
            UserName=before["user"], AccessKeyId=before["access_key_id"], Status="Inactive"
        )
        return {"status": "Inactive"}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        status = self._status(before["user"], before["access_key_id"], aws)
        return None if status == "Inactive" else f"the access key is {status}"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        aws.client("iam").update_access_key(
            UserName=before["user"], AccessKeyId=before["access_key_id"], Status=before["status"]
        )


class DetachAdminPolicy(Remediation):
    action = "detach_admin_policy"

    @staticmethod
    def _attached(kind: str, name: str, aws: Aws) -> set[str]:
        iam = aws.client("iam")
        arg = {f"{kind.title()}Name": name}
        listing = getattr(iam, f"list_attached_{kind}_policies")(**arg)
        return {p["PolicyArn"] for p in listing["AttachedPolicies"]}

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        kind, name, arn = target["kind"], target["name"], target["policy_arn"]
        iam = aws.client("iam")
        entity = getattr(iam, f"get_{kind}")(**{f"{kind.title()}Name": name})[kind.title()]
        _in_lab_path(entity.get("Path", ""), aws, f"{kind} {name}")
        if arn not in self._attached(kind, name, aws):
            raise Skipped("the policy is not attached any more")
        return {"kind": kind, "name": name, "policy_arn": arn}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        kind = before["kind"]
        getattr(aws.client("iam"), f"detach_{kind}_policy")(
            **{f"{kind.title()}Name": before["name"], "PolicyArn": before["policy_arn"]}
        )
        return {"detached": before["policy_arn"]}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        still = before["policy_arn"] in self._attached(before["kind"], before["name"], aws)
        return "the policy is still attached" if still else None

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        kind = before["kind"]
        getattr(aws.client("iam"), f"attach_{kind}_policy")(
            **{f"{kind.title()}Name": before["name"], "PolicyArn": before["policy_arn"]}
        )


class RevokeSessions(Remediation):
    """The console's "Revoke active sessions": an inline policy denying every session issued before now."""

    action = "revoke_sessions"

    @staticmethod
    def _policy(role: str, aws: Aws) -> dict[str, Any] | None:
        try:
            reply = aws.client("iam").get_role_policy(RoleName=role, PolicyName=REVOKE_POLICY)
        except ClientError as exc:
            if _code(exc) == "NoSuchEntity":
                return None
            raise
        document = reply["PolicyDocument"]
        return json.loads(document) if isinstance(document, str) else dict(document)

    @staticmethod
    def _cutoff(document: Mapping[str, Any] | None) -> str | None:
        try:
            return str(document["Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"])  # type: ignore[index]
        except (KeyError, IndexError, TypeError):
            return None

    def before(self, target: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        role = aws.client("iam").get_role(RoleName=target["role"])["Role"]
        _in_lab_path(role.get("Path", ""), aws, f"role {target['role']}")
        return {"role": target["role"], "previous": self._policy(target["role"], aws)}

    def apply(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> dict[str, Any]:
        cutoff = aws.now().strftime("%Y-%m-%dT%H:%M:%SZ")
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff}},
                }
            ],
        }
        aws.client("iam").put_role_policy(
            RoleName=before["role"], PolicyName=REVOKE_POLICY, PolicyDocument=json.dumps(document)
        )
        return {"cutoff": cutoff}

    def verify(self, target: Doc, before: Doc, after: Doc, aws: Aws) -> str | None:
        found = self._cutoff(self._policy(before["role"], aws))
        return None if found == after["cutoff"] else f"the deny policy shows cutoff {found!r}"

    def undo(self, target: Mapping[str, Any], before: Mapping[str, Any], aws: Aws) -> None:
        iam = aws.client("iam")
        if before["previous"] is None:
            iam.delete_role_policy(RoleName=before["role"], PolicyName=REVOKE_POLICY)
        else:
            iam.put_role_policy(
                RoleName=before["role"],
                PolicyName=REVOKE_POLICY,
                PolicyDocument=json.dumps(before["previous"]),
            )


REMEDIATIONS: dict[str, Remediation] = {
    r.action: r
    for r in (
        RevokeSgRule(),
        StartLogging(),
        ReenablePublicAccessBlock(),
        DisableAccessKey(),
        DetachAdminPolicy(),
        RevokeSessions(),
        UnshareSnapshot(),
        RestoreKmsKey(),
        EnforceImdsv2(),
        StartConfigRecorder(),
    )
}
assert set(REMEDIATIONS) == set(ACTIONS)  # noqa: S101 - the two tables must list the same actions


# ---------- the safeguards around a change ----------


def _skipped(state: dict[str, Any], reason: str) -> dict[str, Any]:
    state["remedy"] = {"changed": False, "skipped": clean(reason, 300)}
    return state


def run_remediation(state: dict[str, Any], aws: Aws, store: Store) -> dict[str, Any]:
    """Make the change for `state["run"]["action"]` on `state["target"]`, or say why not.

    Returns the state with `remedy` set (`changed`, `before`, `after`, or `skipped` with the reason) and `t3`
    on the run when something was changed.
    """
    run, target = state["run"], state["target"]
    action = run["action"]
    rem = REMEDIATIONS[action]
    try:
        before = rem.before(target, aws)
    except Skipped as skip:
        return _skipped(state, skip.reason)
    except ClientError as exc:
        if _code(exc) in _GONE:
            return _skipped(state, f"the resource was not found ({_code(exc)})")
        raise
    if not store.claim_cooldown(action, target["label"], aws.settings.cooldown_seconds):
        return _skipped(
            state, f"cooldown: {target['label']} was changed less than {aws.settings.cooldown_seconds} s ago"
        )
    if not store.take_action_slot(aws.settings.action_cap):
        return _skipped(state, f"action cap: {aws.settings.action_cap} automatic changes were made this hour")
    undo = UndoRecord(
        patch_id=run["run_id"],
        applied_at=aws.now(),
        steps=[{"op": ACTIONS[action].op, "action": action, "target": target, "before": before}],
    )
    store.put_undo(run["run_id"], undo.model_dump(mode="json"))  # first: a change must never lack its undo
    after = rem.apply(target, before, aws)
    run["t3"] = iso(aws.now())
    state["remedy"] = {"changed": True, "before": before, "after": after}
    return state


def verify_remediation(state: dict[str, Any], aws: Aws) -> dict[str, Any]:
    """Read the state again. Raises `VerificationFailed` if the change is not there; sets `t4` if it is."""
    remedy = state.get("remedy") or {}
    if not remedy.get("changed"):
        return state  # nothing was changed, so there is nothing to check and no MTTR to record
    rem = REMEDIATIONS[state["run"]["action"]]
    problem = rem.verify(state["target"], remedy["before"], remedy["after"], aws)
    if problem:
        raise VerificationFailed(clean(problem, 300))
    state["run"]["t4"] = iso(aws.now())
    return state


def undo_run(record: Mapping[str, Any], aws: Aws) -> list[str]:
    """Reverse an undo record read from the store. Returns the operations that were reversed."""
    parsed = UndoRecord.model_validate(record)
    done: list[str] = []
    for step in reversed(parsed.steps):
        REMEDIATIONS[step["action"]].undo(step["target"], step["before"], aws)
        done.append(step["op"])
    return done
