"""Builders for small IAM accounts, so each evaluator test reads like the AWS example it comes from."""

from typing import Any

from pathtrace.iam_eval import IamEvaluator

ACCOUNT = "111122223333"
OTHER = "999988887777"
REGION = "ap-southeast-2"


def arn_user(name: str, path: str = "/") -> str:
    return f"arn:aws:iam::{ACCOUNT}:user{path}{name}"


def arn_role(name: str, path: str = "/") -> str:
    return f"arn:aws:iam::{ACCOUNT}:role{path}{name}"


def arn_session(role: str, session: str = "s1") -> str:
    return f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}"


def arn_policy(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:policy/{name}"


ROOT_ARN = f"arn:aws:iam::{ACCOUNT}:root"


def stmt(
    effect: str = "Allow",
    action: Any = None,
    resource: Any = None,
    *,
    not_action: Any = None,
    not_resource: Any = None,
    principal: Any = None,
    not_principal: Any = None,
    condition: dict | None = None,
    sid: str | None = None,
) -> dict:
    out: dict[str, Any] = {"Effect": effect}
    for key, value in (
        ("Action", action),
        ("NotAction", not_action),
        ("Resource", resource),
        ("NotResource", not_resource),
        ("Principal", principal),
        ("NotPrincipal", not_principal),
        ("Condition", condition),
        ("Sid", sid),
    ):
        if value is not None:
            out[key] = value
    return out


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **kw: Any) -> dict:
    return stmt("Allow", action, resource, **kw)


def deny(action: Any, resource: Any = "*", **kw: Any) -> dict:
    return stmt("Deny", action, resource, **kw)


def managed(name: str, document: dict) -> dict:
    return {
        "PolicyName": name,
        "Arn": arn_policy(name),
        "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": document}],
    }


def _inline(policies: dict[str, dict] | None) -> list[dict]:
    return [{"PolicyName": n, "PolicyDocument": d} for n, d in (policies or {}).items()]


def _attached(names: list[str] | None) -> list[dict]:
    return [{"PolicyName": n, "PolicyArn": arn_policy(n)} for n in (names or [])]


def user(
    name: str,
    *,
    inline: dict | None = None,
    attached: list[str] | None = None,
    groups: list[str] | None = None,
    boundary: str | None = None,
    tags: dict | None = None,
    path: str = "/",
) -> dict:
    out = {
        "UserName": name,
        "UserId": f"AIDA{name.upper()}",
        "Path": path,
        "Arn": arn_user(name, path),
        "UserPolicyList": _inline(inline),
        "AttachedManagedPolicies": _attached(attached),
        "GroupList": groups or [],
        "Tags": [{"Key": k, "Value": v} for k, v in (tags or {}).items()],
    }
    if boundary:
        out["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": arn_policy(boundary),
        }
    return out


def role(
    name: str,
    *,
    inline: dict | None = None,
    attached: list[str] | None = None,
    boundary: str | None = None,
    trust: dict | None = None,
    tags: dict | None = None,
    path: str = "/",
) -> dict:
    default_trust = doc(stmt("Allow", "sts:AssumeRole", principal={"Service": "ec2.amazonaws.com"}))
    out = {
        "RoleName": name,
        "Path": path,
        "Arn": arn_role(name, path),
        "AssumeRolePolicyDocument": trust or default_trust,
        "RolePolicyList": _inline(inline),
        "AttachedManagedPolicies": _attached(attached),
        "Tags": [{"Key": k, "Value": v} for k, v in (tags or {}).items()],
    }
    if boundary:
        out["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": arn_policy(boundary),
        }
    return out


def group(name: str, *, inline: dict | None = None, attached: list[str] | None = None) -> dict:
    return {
        "GroupName": name,
        "GroupPolicyList": _inline(inline),
        "AttachedManagedPolicies": _attached(attached),
    }


def bucket(
    name: str,
    *,
    policy: dict | None = None,
    block: dict | None = None,
    acl_grants: list | None = None,
    tags: dict | None = None,
) -> dict:
    out: dict[str, Any] = {
        "Name": name,
        "Arn": f"arn:aws:s3:::{name}",
        "Policy": policy,
        "PublicAccessBlockConfiguration": block,
    }
    if acl_grants is not None:
        out["Acl"] = {"Grants": acl_grants}
    if tags is not None:
        out["TagSet"] = [{"Key": k, "Value": v} for k, v in tags.items()]
    return out


def kms_key(key_id: str, policy: dict | None, grants: list | None = None) -> dict:
    return {
        "KeyId": key_id,
        "Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}",
        "Policy": policy,
        "Grants": grants or [],
    }


def account(
    *,
    users=(),
    roles=(),
    groups=(),
    policies=(),
    buckets=(),
    keys=(),
    queues=(),
    functions=(),
    secrets=(),
    account_block: dict | None = None,
) -> dict[str, Any]:
    services: dict[str, Any] = {
        "iam": {
            "authorization_details": {
                "UserDetailList": list(users),
                "RoleDetailList": list(roles),
                "GroupDetailList": list(groups),
                "Policies": list(policies),
            }
        },
        "s3": {"buckets": list(buckets)},
        "kms": {"keys": list(keys)},
        "messaging": {"queues": list(queues), "topics": []},
        "lambda": {"functions": list(functions)},
        "secrets_ssm": {"secrets": list(secrets)},
    }
    if account_block is not None:
        services["s3"]["account_public_access_block"] = account_block
    return services


def evaluator(**kw: Any) -> IamEvaluator:
    return IamEvaluator(account(**kw))


def obj(bucket_name: str, key: str = "file.txt") -> str:
    return f"arn:aws:s3:::{bucket_name}/{key}"


def bkt(bucket_name: str) -> str:
    return f"arn:aws:s3:::{bucket_name}"


FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
ALL_USERS = {
    "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
    "Permission": "READ",
}
