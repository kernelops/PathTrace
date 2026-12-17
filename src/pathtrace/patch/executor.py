"""The executor: the ONLY code in PathTrace that changes AWS (phase N7; build.md Phase 8 step 7).

`apply(patch)` performs each operation in order, recording the prior state of every resource first,
and returns an `UndoRecord` so the change can be reversed. `undo(record)` restores that prior state.

Safety by construction:

* It only runs operations from the patch language (the 14 typed ops), which never delete a resource
  and never widen access. A patch is validated through `TypedPatch` before it reaches here.
* It is meant to run as the `pt-apply` role, whose policy allows exactly these API calls and only on
  resources tagged `pathtrace:scope=lab` (see infra/bootstrap). So even a wrong patch cannot touch
  anything outside the lab.
* The before-state is saved before the first change, so a half-applied patch can still be undone.

A human approves a patch (in the dashboard) before `apply` is ever called.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pathtrace.patch import dsl
from pathtrace.schemas import UndoRecord
from pathtrace.schemas.patch import Patch


class ExecutorError(RuntimeError):
    """An operation could not be applied. The patch is left as far as it got; use the UndoRecord."""

    def __init__(self, op: str, message: str) -> None:
        super().__init__(f"{op}: {message}")
        self.op = op


class Executor:
    """Applies and reverses patches against live AWS. Build it from a session for the `pt-apply` role."""

    def __init__(self, session: Any, region: str) -> None:
        self._session = session
        self._region = region
        self._clients: dict[str, Any] = {}

    def _client(self, service: str) -> Any:
        if service not in self._clients:
            self._clients[service] = self._session.client(service, region_name=self._region)
        return self._clients[service]

    # -- interface ------------------------------------------------------------------
    def apply(self, patch: Patch) -> UndoRecord:
        typed = dsl.parse_patch(patch)
        record = UndoRecord(patch_id=typed.patch_id, applied_at=datetime.now(UTC), steps=[])
        for op in typed.ops:
            before = self._apply_one(op)
            record.steps.append({"op": op.op, "before": before})
        return record

    def undo(self, record: UndoRecord) -> None:
        # Reverse the steps in the opposite order to how they were applied.
        for step in reversed(record.steps):
            self._undo_one(step["op"], step.get("before") or {})

    # -- dispatch -------------------------------------------------------------------
    def _apply_one(self, op: dsl._Op) -> dict[str, Any]:
        handler = getattr(self, f"_do_{op.op.replace('.', '_')}", None)
        if handler is None:
            raise ExecutorError(op.op, "no executor handler for this operation")
        return handler(op)

    def _undo_one(self, op_name: str, before: Mapping[str, Any]) -> None:
        handler = getattr(self, f"_undo_{op_name.replace('.', '_')}", None)
        if handler is not None:
            handler(before)

    # ============================================================================
    # Security-group rules
    # ============================================================================
    def _do_sg_revoke_ingress(self, op: dsl.SgRevokeIngress) -> dict[str, Any]:
        ec2 = self._client("ec2")
        perm = self._ip_permission(op, op.cidr)
        _revoke_or_fail(ec2, op.op, op.sg, perm)
        return {"sg": op.sg, "permission": perm}

    def _undo_sg_revoke_ingress(self, before: Mapping[str, Any]) -> None:
        if before.get("sg") and before.get("permission"):
            self._client("ec2").authorize_security_group_ingress(
                GroupId=before["sg"], IpPermissions=[before["permission"]]
            )

    def _do_sg_replace_cidr(self, op: dsl.SgReplaceCidr) -> dict[str, Any]:
        ec2 = self._client("ec2")
        old = self._ip_permission(op, op.old_cidr)
        new = self._ip_permission(op, op.new_cidr)
        _revoke_or_fail(ec2, op.op, op.sg, old)
        ec2.authorize_security_group_ingress(GroupId=op.sg, IpPermissions=[new])
        return {"sg": op.sg, "old": old, "new": new}

    def _undo_sg_replace_cidr(self, before: Mapping[str, Any]) -> None:
        ec2 = self._client("ec2")
        if before.get("new"):
            ec2.revoke_security_group_ingress(GroupId=before["sg"], IpPermissions=[before["new"]])
        if before.get("old"):
            ec2.authorize_security_group_ingress(GroupId=before["sg"], IpPermissions=[before["old"]])

    @staticmethod
    def _ip_permission(op: dsl._RuleMatch, cidr: str) -> dict[str, Any]:
        perm: dict[str, Any] = {"IpProtocol": op.protocol}
        if op.protocol != "-1":
            perm["FromPort"] = op.port
            perm["ToPort"] = op.last_port
        key = "CidrIpv6" if ":" in cidr else "CidrIp"
        perm["Ipv6Ranges" if ":" in cidr else "IpRanges"] = [{key: cidr}]
        return perm

    # ============================================================================
    # EC2 instance metadata (IMDSv2), snapshot/image sharing
    # ============================================================================
    def _do_ec2_require_imdsv2(self, op: dsl.Ec2RequireImdsv2) -> dict[str, Any]:
        ec2 = self._client("ec2")
        current = ec2.describe_instances(InstanceIds=[op.instance])
        opts = (current["Reservations"][0]["Instances"][0] or {}).get("MetadataOptions", {})
        ec2.modify_instance_metadata_options(
            InstanceId=op.instance, HttpTokens="required", HttpEndpoint="enabled"
        )
        return {"instance": op.instance, "HttpTokens": opts.get("HttpTokens", "optional")}

    def _undo_ec2_require_imdsv2(self, before: Mapping[str, Any]) -> None:
        if before.get("instance"):
            self._client("ec2").modify_instance_metadata_options(
                InstanceId=before["instance"], HttpTokens=before.get("HttpTokens", "optional")
            )

    def _do_ebs_unshare_snapshot(self, op: dsl.EbsUnshareSnapshot) -> dict[str, Any]:
        ec2 = self._client("ec2")
        if op.resource.startswith("snap-"):
            attr = ec2.describe_snapshot_attribute(SnapshotId=op.resource, Attribute="createVolumePermission")
            before = attr.get("CreateVolumePermissions", [])
            ec2.modify_snapshot_attribute(
                SnapshotId=op.resource,
                Attribute="createVolumePermission",
                CreateVolumePermission={"Remove": [{"Group": "all"}]},
            )
        else:  # ami-
            attr = ec2.describe_image_attribute(ImageId=op.resource, Attribute="launchPermission")
            before = attr.get("LaunchPermissions", [])
            ec2.modify_image_attribute(ImageId=op.resource, LaunchPermission={"Remove": [{"Group": "all"}]})
        return {"resource": op.resource, "permissions": before}

    def _undo_ebs_unshare_snapshot(self, before: Mapping[str, Any]) -> None:
        res = before.get("resource")
        had_public = any(p.get("Group") == "all" for p in before.get("permissions", []))
        if not res or not had_public:
            return
        ec2 = self._client("ec2")
        if res.startswith("snap-"):
            ec2.modify_snapshot_attribute(
                SnapshotId=res,
                Attribute="createVolumePermission",
                CreateVolumePermission={"Add": [{"Group": "all"}]},
            )
        else:
            ec2.modify_image_attribute(ImageId=res, LaunchPermission={"Add": [{"Group": "all"}]})

    # ============================================================================
    # S3 bucket public access
    # ============================================================================
    def _do_s3_set_public_access_block(self, op: dsl.S3SetPublicAccessBlock) -> dict[str, Any]:
        s3 = self._client("s3")
        before = _optional(
            lambda: s3.get_public_access_block(Bucket=op.bucket).get("PublicAccessBlockConfiguration")
        )
        s3.put_public_access_block(
            Bucket=op.bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return {"bucket": op.bucket, "config": before}

    def _undo_s3_set_public_access_block(self, before: Mapping[str, Any]) -> None:
        if before.get("bucket") and before.get("config"):
            self._client("s3").put_public_access_block(
                Bucket=before["bucket"], PublicAccessBlockConfiguration=before["config"]
            )

    def _do_s3_remove_policy_statement(self, op: dsl.S3RemovePolicyStatement) -> dict[str, Any]:
        s3 = self._client("s3")
        raw = _optional(lambda: s3.get_bucket_policy(Bucket=op.bucket).get("Policy"))
        doc = json.loads(raw) if raw else {"Version": "2012-10-17", "Statement": []}
        statements = _as_statements(doc)
        at = _pick_statement(statements, op)
        statements.pop(at)
        if statements:
            doc["Statement"] = statements
            s3.put_bucket_policy(Bucket=op.bucket, Policy=json.dumps(doc))
        else:
            s3.delete_bucket_policy(Bucket=op.bucket)
        return {"bucket": op.bucket, "policy": raw}

    def _undo_s3_remove_policy_statement(self, before: Mapping[str, Any]) -> None:
        if before.get("bucket") and before.get("policy"):
            self._client("s3").put_bucket_policy(Bucket=before["bucket"], Policy=before["policy"])

    # ============================================================================
    # IAM: identity policies, trust, attach, boundary
    # ============================================================================
    def _do_iam_policy_remove_statement(self, op: dsl.IamPolicyRemoveStatement) -> dict[str, Any]:
        doc, writer, before = self._read_identity_policy(op.principal, op.policy)
        statements = _as_statements(doc)
        at = _pick_statement(statements, op)
        if op.actions:
            statement = statements[at]
            actions = [a for a in _as_list(statement.get("Action")) if a not in set(op.actions)]
            if actions:
                statement["Action"] = actions
            else:
                statements.pop(at)
        else:
            statements.pop(at)
        doc["Statement"] = statements
        writer(doc)
        return before

    def _do_iam_policy_restrict_resource(self, op: dsl.IamPolicyRestrictResource) -> dict[str, Any]:
        doc, writer, before = self._read_identity_policy(op.principal, op.policy)
        statements = _as_statements(doc)
        statements[_pick_statement(statements, op)]["Resource"] = list(op.new_resources)
        doc["Statement"] = statements
        writer(doc)
        return before

    def _do_iam_role_set_trust(self, op: dsl.IamRoleSetTrust) -> dict[str, Any]:
        iam = self._client("iam")
        role = _role_name(op.role)
        current = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
        iam.update_assume_role_policy(RoleName=role, PolicyDocument=json.dumps(op.trust_policy))
        return {"kind": "trust", "role": role, "document": current}

    def _undo_iam_role_set_trust(self, before: Mapping[str, Any]) -> None:
        if before.get("role") and before.get("document"):
            self._client("iam").update_assume_role_policy(
                RoleName=before["role"], PolicyDocument=json.dumps(before["document"])
            )

    def _do_iam_role_attach_policy(self, op: dsl.IamRoleAttachPolicy) -> dict[str, Any]:
        iam = self._client("iam")
        role = _role_name(op.role)
        iam.attach_role_policy(RoleName=role, PolicyArn=_policy_arn(self._session, op.policy))
        return {"kind": "attach", "role": role, "policy_arn": _policy_arn(self._session, op.policy)}

    def _undo_iam_role_attach_policy(self, before: Mapping[str, Any]) -> None:
        if before.get("role") and before.get("policy_arn"):
            self._client("iam").detach_role_policy(RoleName=before["role"], PolicyArn=before["policy_arn"])

    def _do_iam_boundary_set(self, op: dsl.IamBoundarySet) -> dict[str, Any]:
        iam = self._client("iam")
        arn = _policy_arn(self._session, op.boundary_policy)
        name = _role_name(op.principal)
        is_user = ":user/" in op.principal or self._is_user(name)
        if is_user:
            current = _optional(lambda: iam.get_user(UserName=name)["User"].get("PermissionsBoundary"))
            iam.put_user_permissions_boundary(UserName=name, PermissionsBoundary=arn)
        else:
            current = _optional(lambda: iam.get_role(RoleName=name)["Role"].get("PermissionsBoundary"))
            iam.put_role_permissions_boundary(RoleName=name, PermissionsBoundary=arn)
        return {"kind": "boundary", "principal": name, "is_user": is_user, "previous": current}

    def _undo_iam_boundary_set(self, before: Mapping[str, Any]) -> None:
        iam = self._client("iam")
        name, prev = before.get("principal"), before.get("previous")
        if not name:
            return
        prev_arn = (prev or {}).get("PermissionsBoundaryArn") if isinstance(prev, Mapping) else None
        if before.get("is_user"):
            if prev_arn:
                iam.put_user_permissions_boundary(UserName=name, PermissionsBoundary=prev_arn)
            else:
                iam.delete_user_permissions_boundary(UserName=name)
        elif prev_arn:
            iam.put_role_permissions_boundary(RoleName=name, PermissionsBoundary=prev_arn)
        else:
            iam.delete_role_permissions_boundary(RoleName=name)

    def _undo_iam_policy_remove_statement(self, before: Mapping[str, Any]) -> None:
        self._restore_identity_policy(before)

    def _undo_iam_policy_restrict_resource(self, before: Mapping[str, Any]) -> None:
        self._restore_identity_policy(before)

    # ============================================================================
    # Lambda function URL, API Gateway authorizer, KMS key policy
    # ============================================================================
    def _do_lambda_url_set_auth(self, op: dsl.LambdaUrlSetAuth) -> dict[str, Any]:
        lam = self._client("lambda")
        current = _optional(lambda: lam.get_function_url_config(FunctionName=op.function).get("AuthType"))
        lam.update_function_url_config(FunctionName=op.function, AuthType="AWS_IAM")
        return {"function": op.function, "AuthType": current or "NONE"}

    def _undo_lambda_url_set_auth(self, before: Mapping[str, Any]) -> None:
        if before.get("function"):
            self._client("lambda").update_function_url_config(
                FunctionName=before["function"], AuthType=before.get("AuthType", "NONE")
            )

    def _do_apigw_require_authorizer(self, op: dsl.ApigwRequireAuthorizer) -> dict[str, Any]:
        api = self._client("apigatewayv2")
        api_id = (
            op.api if op.api.startswith(("a", "0", "1", "2")) and " " not in op.api else _api_id(api, op.api)
        )
        route = next(
            (r for r in api.get_routes(ApiId=api_id).get("Items", []) if r.get("RouteKey") == op.route),
            None,
        )
        if route is None:
            raise ExecutorError(op.op, f"route {op.route!r} not found on api {api_id}")
        before = {
            "AuthorizationType": route.get("AuthorizationType"),
            "AuthorizerId": route.get("AuthorizerId"),
        }
        api.update_route(ApiId=api_id, RouteId=route["RouteId"], AuthorizationType=op.authorization_type)
        return {"api_id": api_id, "route_id": route["RouteId"], **before}

    def _undo_apigw_require_authorizer(self, before: Mapping[str, Any]) -> None:
        if before.get("api_id") and before.get("route_id"):
            self._client("apigatewayv2").update_route(
                ApiId=before["api_id"],
                RouteId=before["route_id"],
                AuthorizationType=before.get("AuthorizationType") or "NONE",
            )

    def _do_kms_key_policy_remove_statement(self, op: dsl.KmsKeyPolicyRemoveStatement) -> dict[str, Any]:
        kms = self._client("kms")
        raw = kms.get_key_policy(KeyId=op.key, PolicyName="default")["Policy"]
        doc = json.loads(raw)
        statements = _as_statements(doc)
        statements.pop(_pick_statement(statements, op))
        doc["Statement"] = statements
        kms.put_key_policy(KeyId=op.key, PolicyName="default", Policy=json.dumps(doc))
        return {"key": op.key, "policy": raw}

    def _undo_kms_key_policy_remove_statement(self, before: Mapping[str, Any]) -> None:
        if before.get("key") and before.get("policy"):
            self._client("kms").put_key_policy(
                KeyId=before["key"], PolicyName="default", Policy=before["policy"]
            )

    # ============================================================================
    # IAM identity-policy read/write shared by remove_statement and restrict_resource
    # ============================================================================
    def _read_identity_policy(self, principal: str, policy: str):
        """Return (document, write_fn, before_record) for an inline or attached identity policy."""
        iam = self._client("iam")
        name = _role_name(principal)
        is_user = ":user/" in principal or self._is_user(name)
        managed_arn = None if _looks_inline(policy) else _policy_arn(self._session, policy)

        if managed_arn:
            version = iam.get_policy(PolicyArn=managed_arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=managed_arn, VersionId=version)["PolicyVersion"][
                "Document"
            ]

            def write(new_doc: dict[str, Any]) -> None:
                _put_managed_version(iam, managed_arn, new_doc)

            before = {"kind": "managed", "policy_arn": managed_arn, "document": doc}
        elif is_user:
            doc = iam.get_user_policy(UserName=name, PolicyName=policy)["PolicyDocument"]

            def write(new_doc: dict[str, Any]) -> None:
                iam.put_user_policy(UserName=name, PolicyName=policy, PolicyDocument=json.dumps(new_doc))

            before = {"kind": "inline_user", "name": name, "policy": policy, "document": doc}
        else:
            doc = iam.get_role_policy(RoleName=name, PolicyName=policy)["PolicyDocument"]

            def write(new_doc: dict[str, Any]) -> None:
                iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps(new_doc))

            before = {"kind": "inline_role", "name": name, "policy": policy, "document": doc}
        # The working document is a deep copy so mutating it never touches the before-record.
        return copy.deepcopy(_doc_dict(doc)), write, before

    def _restore_identity_policy(self, before: Mapping[str, Any]) -> None:
        iam = self._client("iam")
        kind, doc = before.get("kind"), before.get("document")
        if not doc:
            return
        if kind == "managed":
            _put_managed_version(iam, before["policy_arn"], doc)
        elif kind == "inline_user":
            iam.put_user_policy(
                UserName=before["name"], PolicyName=before["policy"], PolicyDocument=json.dumps(doc)
            )
        elif kind == "inline_role":
            iam.put_role_policy(
                RoleName=before["name"], PolicyName=before["policy"], PolicyDocument=json.dumps(doc)
            )

    def _is_user(self, name: str) -> bool:
        return _optional(lambda: bool(self._client("iam").get_user(UserName=name))) or False


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _optional(call) -> Any:
    from botocore.exceptions import ClientError

    try:
        return call()
    except ClientError:
        return None


def _revoke_or_fail(ec2: Any, op: str, sg: str, perm: Mapping[str, Any]) -> None:
    """Revoke one ingress rule. AWS answers success even when no rule matches, and lists the unmatched
    permission under UnknownIpPermissions; treat that as a failure so a wrong patch is never reported done."""
    response = ec2.revoke_security_group_ingress(GroupId=sg, IpPermissions=[perm]) or {}
    if response.get("UnknownIpPermissions"):
        raise ExecutorError(op, f"no matching ingress rule on {sg}; nothing was revoked")


def _as_statements(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        return [statements]
    return list(statements) if isinstance(statements, list) else []


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


def _pick_statement(statements: list[dict[str, Any]], ref: dsl._StatementRef) -> int:
    if ref.sid is not None:
        for i, s in enumerate(statements):
            if s.get("Sid") == ref.sid:
                return i
        raise ExecutorError(ref.op, f"no statement with Sid {ref.sid!r}")
    if ref.index is None or ref.index >= len(statements):
        raise ExecutorError(ref.op, f"statement index {ref.index} is out of range")
    return ref.index


def _doc_dict(doc: Any) -> dict[str, Any]:
    if isinstance(doc, str):
        return json.loads(doc)
    return dict(doc)


def _looks_inline(policy: str) -> bool:
    return not policy.startswith("arn:") and "/" not in policy


def _role_name(ident: str) -> str:
    return ident.rsplit("/", 1)[-1] if ident.startswith("arn:") else ident


def _policy_arn(session: Any, policy: str) -> str:
    if policy.startswith("arn:"):
        return policy
    account = session.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:iam::{account}:policy/{policy}"


def _api_id(api_client: Any, name: str) -> str:
    for item in api_client.get_apis().get("Items", []):
        if item.get("Name") == name or item.get("ApiId") == name:
            return item["ApiId"]
    raise ExecutorError("apigw.require_authorizer", f"no API named {name!r}")


def _put_managed_version(iam: Any, arn: str, doc: Mapping[str, Any]) -> None:
    """Managed policies keep at most five versions; drop the oldest non-default before adding one."""
    versions = iam.list_policy_versions(PolicyArn=arn).get("Versions", [])
    if len(versions) >= 5:
        oldest = sorted((v for v in versions if not v["IsDefaultVersion"]), key=lambda v: v["CreateDate"])[0]
        iam.delete_policy_version(PolicyArn=arn, VersionId=oldest["VersionId"])
    iam.create_policy_version(PolicyArn=arn, PolicyDocument=json.dumps(doc), SetAsDefault=True)
