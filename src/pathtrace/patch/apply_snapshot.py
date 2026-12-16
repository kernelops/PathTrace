"""Apply a patch to a copy of a snapshot (phase S7, task S7.1; build.md Phase 8 step 2).

Each operation edits the raw snapshot JSON the way AWS would change the real resource: `sg.revoke_ingress`
removes the CIDR from `IpPermissions`, `ec2.require_imdsv2` sets `MetadataOptions.HttpTokens`, and so on. The
graph and the evaluator are then rebuilt from the edited copy by the same code that scanned the original, so
the verifier and the scanner cannot disagree about what a change does.

The input snapshot is never modified. An operation that cannot be applied (the resource is not in the
snapshot, the statement is not there, the policy is AWS-managed and cannot be edited) raises `PatchError`
with a reason the verifier hands back to the generator. Nothing is skipped silently.

When an operation removes the last statement of an identity policy, the policy keeps one harmless statement
(`sts:GetCallerIdentity`, which every principal may call anyway), because AWS refuses an empty policy
document and deleting the policy would be a deletion. The same holds for a KMS key policy, which may not end
up empty: removing its last statement is refused. A bucket policy may end up absent.
"""

import copy
import ipaddress
import json
from collections.abc import Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass, field
from typing import Any

from pathtrace.patch import dsl
from pathtrace.schemas import PolicyKind, Snapshot

KEEP_STATEMENT = {
    "Sid": "PathTraceKeep",
    "Effect": "Allow",
    "Action": "sts:GetCallerIdentity",
    "Resource": "*",
}
_PUBLIC_ACCESS_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


class PatchError(Exception):
    """An operation that cannot be applied to this snapshot. `args[0]` says why."""

    def __init__(self, op: str, reason: str) -> None:
        super().__init__(f"{op}: {reason}")
        self.op = op
        self.reason = reason


@dataclass(frozen=True)
class ChangedDocument:
    """A policy document an operation wrote, for the policy lint (V5) and the simulator (V6)."""

    op_index: int
    op: str
    label: str
    kind: PolicyKind
    document: Mapping[str, Any]
    principal: str | None = None  # whose policy it is, for identity policies
    before: Mapping[str, Any] | None = None  # the document as it was, for Access Analyzer CheckNoNewAccess


@dataclass(frozen=True)
class Applied:
    snapshot: Snapshot
    changed: list[ChangedDocument] = field(default_factory=list)


Services = MutableMapping[str, Any]


# ---------- small helpers ----------


def _service(services: Services, name: str, op: str) -> Mapping[str, Any]:
    data = services.get(name)
    if not isinstance(data, MutableMapping) or "not_collected" in data:
        raise PatchError(op, f"the snapshot has no '{name}' data")
    return data


def _list(parent: Mapping[str, Any], key: str) -> list[Any]:
    value = parent.get(key)
    return value if isinstance(value, list) else []


def _tail(ident: str) -> str:
    """The name at the end of an ARN (`role/path/name` is `name`), or the string itself."""
    return ident.rsplit("/", 1)[-1].rsplit(":", 1)[-1] if ident.startswith("arn:") else ident


def _doc(value: Any, op: str) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise PatchError(op, "a policy document in the snapshot is not valid JSON") from None
    if not isinstance(value, dict):
        raise PatchError(op, "a policy document in the snapshot is not an object")
    return value


def _statements(doc: dict[str, Any]) -> list[Any]:
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
        doc["Statement"] = statements
    if not isinstance(statements, list):
        statements = []
        doc["Statement"] = statements
    return statements


def _pick(statements: list[Any], ref: dsl._StatementRef, where: str, op: str) -> int:
    if ref.index is not None:
        if ref.index >= len(statements):
            raise PatchError(op, f"{where} has no statement at index {ref.index}")
        return ref.index
    matches = [i for i, s in enumerate(statements) if isinstance(s, Mapping) and s.get("Sid") == ref.sid]
    if not matches:
        raise PatchError(op, f"{where} has no statement with Sid {ref.sid!r}")
    return matches[0]


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


# ---------- IAM ----------


def _details(services: Services, op: str) -> Mapping[str, Any]:
    iam = _service(services, "iam", op)
    details = iam.get("authorization_details")
    if not isinstance(details, MutableMapping):
        raise PatchError(op, "the snapshot has no IAM authorization details")
    return details


_KINDS = (
    ("user", "UserDetailList", "UserName", "UserPolicyList"),
    ("role", "RoleDetailList", "RoleName", "RolePolicyList"),
    ("group", "GroupDetailList", "GroupName", "GroupPolicyList"),
)


def _principal(details: Mapping[str, Any], ident: str, op: str) -> tuple[str, dict[str, Any]]:
    for kind, list_key, name_key, _ in _KINDS:
        for record in _list(details, list_key):
            if ident in (record.get(name_key), record.get("Arn")):
                return kind, record
    wanted = _tail(ident)
    for kind, list_key, name_key, _ in _KINDS:
        for record in _list(details, list_key):
            if record.get(name_key) == wanted and ident.startswith("arn:"):
                return kind, record
    raise PatchError(op, f"no user, role or group named {ident!r} in the snapshot")


def _inline_key(kind: str) -> str:
    return next(k[3] for k in _KINDS if k[0] == kind)


@dataclass
class _Holder:
    """Where a policy document lives, so it can be read and written back."""

    container: MutableMapping[str, Any]
    key: str
    label: str

    def read(self, op: str) -> dict[str, Any]:
        doc = _doc(self.container[self.key], op)
        self.container[self.key] = doc  # a JSON string becomes an object, in the copy only
        return doc


def _policy_holder(
    details: Mapping[str, Any], kind: str, record: dict[str, Any], policy: str, op: str
) -> _Holder:
    owners = [(kind, record)]
    if kind == "user":
        groups = set(_list(record, "GroupList"))
        owners += [("group", g) for g in _list(details, "GroupDetailList") if g.get("GroupName") in groups]
    customer = {p.get("Arn"): p for p in _list(details, "Policies")}
    saw_aws_managed = False
    for owner_kind, owner in owners:
        for entry in _list(owner, _inline_key(owner_kind)):
            if entry.get("PolicyName") == policy:
                return _Holder(entry, "PolicyDocument", f"inline policy {policy!r}")
        for attached in _list(owner, "AttachedManagedPolicies"):
            if policy not in (attached.get("PolicyName"), attached.get("PolicyArn")):
                continue
            managed = customer.get(attached.get("PolicyArn"))
            if managed is None:
                saw_aws_managed = True
                continue
            for version in _list(managed, "PolicyVersionList"):
                if version.get("IsDefaultVersion"):
                    return _Holder(version, "Document", f"managed policy {managed.get('PolicyName')!r}")
    if saw_aws_managed or policy.startswith("arn:aws:iam::aws:"):
        raise PatchError(op, f"{policy!r} is an AWS-managed policy and cannot be edited")
    raise PatchError(
        op, f"{policy!r} is not an inline or attached customer-managed policy of {record_name(record)!r}"
    )


def record_name(record: Mapping[str, Any]) -> str:
    return str(
        record.get("UserName") or record.get("RoleName") or record.get("GroupName") or record.get("Arn")
    )


def _iam_remove_statement(
    services: Services, op: dsl.IamPolicyRemoveStatement, i: int
) -> list[ChangedDocument]:
    details = _details(services, op.op)
    kind, record = _principal(details, op.principal, op.op)
    holder = _policy_holder(details, kind, record, op.policy, op.op)
    doc = holder.read(op.op)
    before = copy.deepcopy(doc)
    statements = _statements(doc)
    at = _pick(statements, op, holder.label, op.op)
    statement = statements[at]
    if op.actions:
        if "NotAction" in statement:
            raise PatchError(
                op.op, "that statement uses NotAction, so single actions cannot be removed from it"
            )
        present = _strings(statement.get("Action"))
        lowered = {a.lower() for a in op.actions}
        missing = [a for a in op.actions if a.lower() not in {p.lower() for p in present}]
        if missing:
            raise PatchError(op.op, f"the statement does not grant {', '.join(missing)} by name")
        remaining = [a for a in present if a.lower() not in lowered]
        if remaining:
            statement["Action"] = remaining if len(remaining) > 1 else remaining[0]
        else:
            del statements[at]
    else:
        del statements[at]
    if not statements:
        statements.append(copy.deepcopy(KEEP_STATEMENT))
    return [
        ChangedDocument(
            i, op.op, f"{holder.label} of {record_name(record)}", "identity", doc, record_name(record), before
        )
    ]


def _iam_restrict_resource(
    services: Services, op: dsl.IamPolicyRestrictResource, i: int
) -> list[ChangedDocument]:
    details = _details(services, op.op)
    kind, record = _principal(details, op.principal, op.op)
    holder = _policy_holder(details, kind, record, op.policy, op.op)
    doc = holder.read(op.op)
    before = copy.deepcopy(doc)
    statements = _statements(doc)
    statement = statements[_pick(statements, op, holder.label, op.op)]
    if "NotResource" in statement:
        raise PatchError(op.op, "that statement uses NotResource, so its resources cannot be restricted")
    if statement.get("Effect") != "Allow":
        raise PatchError(op.op, "only an Allow statement can be restricted")
    statement["Resource"] = list(op.new_resources) if len(op.new_resources) > 1 else op.new_resources[0]
    return [
        ChangedDocument(
            i, op.op, f"{holder.label} of {record_name(record)}", "identity", doc, record_name(record), before
        )
    ]


def _iam_set_trust(services: Services, op: dsl.IamRoleSetTrust, i: int) -> list[ChangedDocument]:
    details = _details(services, op.op)
    kind, record = _principal(details, op.role, op.op)
    if kind != "role":
        raise PatchError(op.op, f"{op.role!r} is a {kind}, not a role")
    before = copy.deepcopy(record.get("AssumeRolePolicyDocument"))
    record["AssumeRolePolicyDocument"] = copy.deepcopy(op.trust_policy)
    return [
        ChangedDocument(
            i,
            op.op,
            f"trust policy of {record_name(record)}",
            "resource",
            record["AssumeRolePolicyDocument"],
            None,
            before,
        )
    ]


def _managed_arn(details: Mapping[str, Any], ident: str, op: str) -> tuple[str, str]:
    """(name, ARN) of a managed policy given by name or ARN. A name not defined in the account is AWS's."""
    for policy in _list(details, "Policies"):
        if ident in (policy.get("PolicyName"), policy.get("Arn")):
            return str(policy["PolicyName"]), str(policy["Arn"])
    if ident.startswith("arn:"):
        return _tail(ident), ident
    return ident, f"arn:aws:iam::aws:policy/{ident}"


def _iam_attach_policy(services: Services, op: dsl.IamRoleAttachPolicy, i: int) -> list[ChangedDocument]:
    details = _details(services, op.op)
    kind, record = _principal(details, op.role, op.op)
    if kind != "role":
        raise PatchError(op.op, f"{op.role!r} is a {kind}, not a role")
    name, arn = _managed_arn(details, op.policy, op.op)
    attached = record.setdefault("AttachedManagedPolicies", [])
    if not any(a.get("PolicyArn") == arn for a in attached):
        attached.append({"PolicyName": name, "PolicyArn": arn})
    return []


def _iam_set_boundary(services: Services, op: dsl.IamBoundarySet, i: int) -> list[ChangedDocument]:
    details = _details(services, op.op)
    kind, record = _principal(details, op.principal, op.op)
    if kind == "group":
        raise PatchError(op.op, "a group cannot have a permissions boundary")
    _, arn = _managed_arn(details, op.boundary_policy, op.op)
    record["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": arn}
    return []


# ---------- network and compute ----------


def _sg(services: Services, group: str, op: str) -> dict[str, Any]:
    for record in _list(_service(services, "ec2_vpc", op), "security_groups"):
        if record.get("GroupId") == group:
            return record
    raise PatchError(op, f"no security group {group!r} in the snapshot")


def _rule_matches(permission: Mapping[str, Any], op: dsl._RuleMatch) -> bool:
    if str(permission.get("IpProtocol")) != op.protocol:
        return False
    return op.protocol == "-1" or (
        permission.get("FromPort") == op.port and permission.get("ToPort") == op.last_port
    )


def _range_slot(cidr: str) -> tuple[str, str]:
    return ("Ipv6Ranges", "CidrIpv6") if ":" in cidr else ("IpRanges", "CidrIp")


def _same_block(a: Any, b: str) -> bool:
    try:
        return ipaddress.ip_network(str(a), strict=False) == ipaddress.ip_network(b, strict=False)
    except ValueError:
        return False


def _sg_revoke(services: Services, op: dsl.SgRevokeIngress, i: int) -> list[ChangedDocument]:
    group = _sg(services, op.sg, op.op)
    list_key, cidr_key = _range_slot(op.cidr)
    removed = False
    kept: list[Any] = []
    for permission in _list(group, "IpPermissions"):
        if _rule_matches(permission, op):
            entries = [e for e in _list(permission, list_key) if not _same_block(e.get(cidr_key), op.cidr)]
            removed = removed or len(entries) != len(_list(permission, list_key))
            permission[list_key] = entries
            others = any(
                _list(permission, k) for k in ("IpRanges", "Ipv6Ranges", "UserIdGroupPairs", "PrefixListIds")
            )
            if not others:
                continue  # nothing is left in this rule, so the rule goes
        kept.append(permission)
    if not removed:
        raise PatchError(op.op, f"{op.sg} has no ingress rule for {op.protocol} {op.port} open to {op.cidr}")
    group["IpPermissions"] = kept
    return []


def _sg_replace(services: Services, op: dsl.SgReplaceCidr, i: int) -> list[ChangedDocument]:
    group = _sg(services, op.sg, op.op)
    list_key, cidr_key = _range_slot(op.old_cidr)
    changed = False
    for permission in _list(group, "IpPermissions"):
        if not _rule_matches(permission, op):
            continue
        entries = _list(permission, list_key)
        for entry in list(entries):
            if _same_block(entry.get(cidr_key), op.old_cidr):
                changed = True
                if any(_same_block(e.get(cidr_key), op.new_cidr) for e in entries):
                    entries.remove(entry)
                else:
                    entry[cidr_key] = op.new_cidr
    if not changed:
        raise PatchError(
            op.op, f"{op.sg} has no ingress rule for {op.protocol} {op.port} open to {op.old_cidr}"
        )
    return []


def _imds(services: Services, op: dsl.Ec2RequireImdsv2, i: int) -> list[ChangedDocument]:
    for record in _list(_service(services, "ec2_vpc", op.op), "instances"):
        if record.get("InstanceId") == op.instance:
            options = record.setdefault("MetadataOptions", {})
            options["HttpTokens"] = "required"
            return []
    raise PatchError(op.op, f"no instance {op.instance!r} in the snapshot")


# ---------- data, functions and APIs ----------


def _bucket(services: Services, name: str, op: str) -> dict[str, Any]:
    for record in _list(_service(services, "s3", op), "buckets"):
        if name in (record.get("Name"), record.get("Arn")):
            return record
    raise PatchError(op, f"no bucket {name!r} in the snapshot")


def _public_block(services: Services, op: dsl.S3SetPublicAccessBlock, i: int) -> list[ChangedDocument]:
    bucket = _bucket(services, op.bucket, op.op)
    bucket["PublicAccessBlockConfiguration"] = dict.fromkeys(_PUBLIC_ACCESS_FLAGS, True)
    return []


def _bucket_statement(services: Services, op: dsl.S3RemovePolicyStatement, i: int) -> list[ChangedDocument]:
    bucket = _bucket(services, op.bucket, op.op)
    if bucket.get("Policy") in (None, "", {}):
        raise PatchError(op.op, f"bucket {op.bucket!r} has no bucket policy")
    doc = _doc(bucket["Policy"], op.op)
    before = copy.deepcopy(doc)
    statements = _statements(doc)
    del statements[_pick(statements, op, f"the policy of bucket {op.bucket!r}", op.op)]
    bucket["Policy"] = doc if statements else None
    changed = ChangedDocument(i, op.op, f"bucket policy of {op.bucket}", "resource", doc, None, before)
    return [changed] if statements else []


def _key(services: Services, ident: str, op: str) -> dict[str, Any]:
    for record in _list(_service(services, "kms", op), "keys"):
        if ident in (record.get("KeyId"), record.get("Arn")) or str(record.get("Arn", "")).endswith(
            f"/{ident}"
        ):
            return record
    raise PatchError(op, f"no KMS key {ident!r} in the snapshot")


def _key_statement(services: Services, op: dsl.KmsKeyPolicyRemoveStatement, i: int) -> list[ChangedDocument]:
    key = _key(services, op.key, op.op)
    doc = _doc(key.get("Policy"), op.op)
    before = copy.deepcopy(doc)
    statements = _statements(doc)
    at = _pick(statements, op, f"the policy of key {op.key!r}", op.op)
    if len(statements) == 1:
        raise PatchError(op.op, "that is the key's only statement; a key may not be left without a policy")
    del statements[at]
    key["Policy"] = doc
    return [ChangedDocument(i, op.op, f"key policy of {op.key}", "resource", doc, None, before)]


def _lambda_url(services: Services, op: dsl.LambdaUrlSetAuth, i: int) -> list[ChangedDocument]:
    wanted = _tail(op.function) if op.function.startswith("arn:") else op.function
    for record in _list(_service(services, "lambda", op.op), "functions"):
        if wanted in (record.get("FunctionName"), _tail(str(record.get("FunctionArn", "")))):
            urls = _list(record, "UrlConfigs")
            if not urls:
                raise PatchError(op.op, f"function {op.function!r} has no function URL")
            for url in urls:
                url["AuthType"] = op.auth_type
            return []
    raise PatchError(op.op, f"no function {op.function!r} in the snapshot")


def _route(services: Services, op: dsl.ApigwRequireAuthorizer, i: int) -> list[ChangedDocument]:
    apigw = _service(services, "apigw", op.op)
    found = False
    for api in _list(apigw, "apis"):
        if op.api in (api.get("ApiId"), api.get("Name")):
            for route in _list(api, "Routes"):
                if route.get("RouteKey") == op.route:
                    route["AuthorizationType"] = op.authorization_type
                    found = True
    verb, _, path = op.route.partition(" ")
    for api in _list(apigw, "rest_apis"):
        if op.api in (api.get("id"), api.get("name")):
            for resource in _list(api, "resources"):
                method = (resource.get("resourceMethods") or {}).get(verb.upper())
                if resource.get("path") == path and isinstance(method, MutableMapping):
                    method["authorizationType"] = op.authorization_type
                    found = True
    if not found:
        raise PatchError(op.op, f"no route {op.route!r} on API {op.api!r} in the snapshot")
    return []


def _unshare(services: Services, op: dsl.EbsUnshareSnapshot, i: int) -> list[ChangedDocument]:
    ebs = _service(services, "ebs", op.op)
    if op.resource.startswith("snap-"):
        for snap in _list(ebs, "snapshots"):
            if snap.get("SnapshotId") == op.resource:
                snap["CreateVolumePermissions"] = [
                    p for p in _list(snap, "CreateVolumePermissions") if p.get("Group") != "all"
                ]
                return []
    else:
        for image in _list(ebs, "images"):
            if image.get("ImageId") == op.resource:
                image["Public"] = False
                image["LaunchPermissions"] = [
                    p for p in _list(image, "LaunchPermissions") if p.get("Group") != "all"
                ]
                return []
    raise PatchError(op.op, f"no {op.resource!r} in the snapshot")


Handler = Callable[[Services, Any, int], list[ChangedDocument]]
HANDLERS: dict[str, Handler] = {
    "sg.revoke_ingress": _sg_revoke,
    "sg.replace_cidr": _sg_replace,
    "iam.policy.remove_statement": _iam_remove_statement,
    "iam.policy.restrict_resource": _iam_restrict_resource,
    "iam.role.set_trust": _iam_set_trust,
    "iam.role.attach_policy": _iam_attach_policy,
    "iam.boundary.set": _iam_set_boundary,
    "s3.set_public_access_block": _public_block,
    "s3.remove_policy_statement": _bucket_statement,
    "ec2.require_imdsv2": _imds,
    "lambda.url.set_auth": _lambda_url,
    "apigw.require_authorizer": _route,
    "ebs.unshare_snapshot": _unshare,
    "kms.key_policy.remove_statement": _key_statement,
}


def _independent_copy(services: Mapping[str, Any]) -> Services:
    """A copy in which no two places share a dict, so editing one policy cannot edit another.

    A snapshot read from a file has no shared parts, but one built in code can (two roles given the same
    statement object). A round trip through JSON separates them.
    """
    try:
        return dict(json.loads(json.dumps(services)))
    except (TypeError, ValueError):
        return copy.deepcopy(dict(services))


def apply_ops(snapshot: Snapshot, ops: Iterable[Any]) -> Applied:
    """Apply typed operations, in order, to a deep copy of the snapshot."""
    services = _independent_copy(snapshot.services)
    changed: list[ChangedDocument] = []
    for i, op in enumerate(ops):
        changed += HANDLERS[op.op](services, op, i)
    return Applied(snapshot.model_copy(update={"services": services}), changed)


def apply_patch(snapshot: Snapshot, patch: dsl.TypedPatch) -> Applied:
    """Apply a validated patch. The snapshot given is left untouched."""
    return apply_ops(snapshot, patch.ops)
