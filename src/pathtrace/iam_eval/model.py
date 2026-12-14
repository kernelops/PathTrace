"""The account as the evaluator sees it: policy statements, principals, resource policies and tags.

Built once from a snapshot (`AccountModel.from_snapshot`). Nothing here decides access; see evaluate.py.

Snapshot keys read (the same assumptions as `pathtrace/posture/README.md`):

* `iam.authorization_details`: users, groups, roles, managed policies (documents decoded);
* `s3.buckets[]`: `Policy`, `Acl.Grants`, `PublicAccessBlockConfiguration`, `TagSet`;
  `s3.account_public_access_block`;
* `kms.keys[]`: `Arn`, `KeyId`, `Policy`, `Grants[]`;
* `lambda.functions[]`: `FunctionArn`, `Policy`;
* `messaging.queues[]` / `topics[]`: `QueueArn` / `TopicArn`, `Policy`;
* `secrets_ssm.secrets[]`: `ARN`, `ResourcePolicy`;
* `ec2_vpc.vpc_endpoints[]`: `VpcEndpointId`, `PolicyDocument`.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from pathtrace.posture.helpers import RESTRICTING_KEYS, as_list, has_restricting_condition, tags_dict

CallerKind = Literal["user", "role", "session", "root", "service", "anonymous", "external"]

ADMIN_ACCESS_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_BUILTIN_MANAGED = {
    ADMIN_ACCESS_ARN: {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    },
}

PUBLIC_ACL_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "anonymous",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "authenticated",
}
# Bucket ACL permission -> (bucket-level actions, object-level actions). Object ACLs are not in the snapshot.
ACL_ACTIONS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "READ": (("s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads"), ()),
    "WRITE": ((), ("s3:PutObject", "s3:DeleteObject")),
    "READ_ACP": (("s3:GetBucketAcl",), ()),
    "WRITE_ACP": (("s3:PutBucketAcl",), ()),
    "FULL_CONTROL": (
        ("s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketAcl", "s3:PutBucketAcl"),
        ("s3:PutObject", "s3:DeleteObject"),
    ),
}


# ---------- statements ----------


@dataclass(frozen=True)
class PrincipalSpec:
    """The `Principal` or `NotPrincipal` element of a resource-based statement."""

    negated: bool = False
    wildcard: bool = False  # "*" or {"AWS": "*"}
    aws: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    unsupported: bool = False  # Federated, CanonicalUser: cannot be matched against a caller


@dataclass(frozen=True)
class Statement:
    effect: str  # "Allow" or "Deny"
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principal: PrincipalSpec | None = None  # None in identity-based policies
    condition: Mapping[str, Any] | None = None
    sid: str | None = None
    source: str = ""  # where the statement came from, for explanations

    def describe(self) -> str:
        label = f" (Sid {self.sid})" if self.sid else ""
        return f"{self.effect} statement{label} in {self.source}"


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(v) for v in as_list(value))


def _principal(statement: Mapping[str, Any]) -> PrincipalSpec | None:
    negated = "NotPrincipal" in statement
    raw = statement.get("NotPrincipal" if negated else "Principal")
    if raw is None:
        return None
    if raw == "*":
        return PrincipalSpec(negated=negated, wildcard=True)
    if not isinstance(raw, Mapping):
        return PrincipalSpec(negated=negated, unsupported=True)
    aws = _strings(raw.get("AWS"))
    return PrincipalSpec(
        negated=negated,
        wildcard="*" in aws,
        aws=tuple(a for a in aws if a != "*"),
        services=_strings(raw.get("Service")),
        unsupported=bool(raw.get("Federated") or raw.get("CanonicalUser")),
    )


def parse_policy(doc: Any, source: str) -> list[Statement]:
    """Statements of a policy document given as a dict or a JSON string. A malformed statement is skipped."""
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            return []
    if not isinstance(doc, Mapping):
        return []
    parsed = []
    for raw in as_list(doc.get("Statement")):
        if not isinstance(raw, Mapping) or raw.get("Effect") not in ("Allow", "Deny"):
            continue
        parsed.append(
            Statement(
                effect=raw["Effect"],
                actions=_strings(raw.get("Action")),
                not_actions=_strings(raw.get("NotAction")),
                resources=_strings(raw.get("Resource")),
                not_resources=_strings(raw.get("NotResource")),
                principal=_principal(raw),
                condition=raw.get("Condition") if isinstance(raw.get("Condition"), Mapping) else None,
                sid=raw.get("Sid"),
                source=source,
            )
        )
    return parsed


def is_public_statement(statement: Statement) -> bool:
    """An Allow for everyone with nothing that narrows who can use it. Block Public Access acts on these."""
    p = statement.principal
    return (
        statement.effect == "Allow"
        and p is not None
        and p.wildcard
        and not p.negated
        and not has_restricting_condition({"Condition": statement.condition or {}}, RESTRICTING_KEYS)
    )


# ---------- callers and resources ----------


@dataclass
class Caller:
    arn: str
    kind: CallerKind
    account: str | None = None
    name: str | None = None  # user name, or role name for roles and sessions
    role_arn: str | None = None  # for a session, the role it came from
    user_id: str | None = None
    identity: list[Statement] = field(default_factory=list)
    boundary: list[Statement] | None = None  # None: no boundary
    boundary_unresolved: bool = False
    unresolved_policies: list[str] = field(
        default_factory=list
    )  # attached policies whose documents are unknown
    tags: dict[str, str] = field(default_factory=dict)
    in_snapshot: bool = True

    @property
    def has_boundary(self) -> bool:
        return self.boundary is not None or self.boundary_unresolved


@dataclass
class ResourceInfo:
    """What the evaluator needs to know about the resource a request touches."""

    service: str = ""  # "s3", "kms", "iam-role", "lambda", ... or "" when no resource policy applies
    arn: str = ""
    found: bool = False
    # True when the snapshot collected this service and the resource belongs to this account. Then "not
    # found" means the resource has no policy we can see; otherwise its policy is simply unknown.
    knowable: bool = False
    statements: list[Statement] = field(default_factory=list)  # resource-based policy
    needs_resource_grant: bool = False  # KMS keys and role trust policies: IAM alone is never enough
    tags: dict[str, str] | None = None  # None: tags unknown
    restrict_public: bool = False  # S3 RestrictPublicBuckets in force
    ignore_public_acls: bool = False
    owner_account: str | None = None
    vpc_endpoint_policy_unsupported: set[str] = field(default_factory=set)


def _arn_parts(arn: str) -> list[str]:
    return arn.split(":", 5)


def _same_resource(service: str, known_arn: str, requested: str) -> bool:
    """Does a request's ARN point at the resource whose ARN is `known_arn`?

    A Lambda alias or version belongs to its function. Secrets Manager ARNs end in a random suffix
    (`-AbCdEf`) that a caller may leave out.
    """
    if not known_arn:
        return False
    if known_arn == requested:
        return True
    if service == "lambda":
        want, have = known_arn.split(":"), requested.split(":")
        return len(want) >= 7 and have[:7] == want[:7]
    if service == "secretsmanager":
        return known_arn.startswith(requested + "-")
    return False


def account_of(arn: str) -> str | None:
    parts = _arn_parts(arn)
    return parts[4] if len(parts) == 6 and parts[4].isdigit() else None


class AccountModel:
    def __init__(self, services: Mapping[str, Any]) -> None:
        iam = services.get("iam")
        if iam is None or "not_collected" in iam:
            raise ValueError("the snapshot has no IAM data, so permissions cannot be evaluated")
        details = iam.get("authorization_details") or {}
        self._services = services
        self._managed: dict[str, Any] = dict(_BUILTIN_MANAGED)
        for policy in as_list(details.get("Policies")):
            for version in as_list(policy.get("PolicyVersionList")):
                if version.get("IsDefaultVersion"):
                    self._managed[policy["Arn"]] = version.get("Document")
        self._groups = {g["GroupName"]: g for g in as_list(details.get("GroupDetailList"))}
        self._users = {u["Arn"]: u for u in as_list(details.get("UserDetailList"))}
        self._roles = {r["Arn"]: r for r in as_list(details.get("RoleDetailList"))}
        self._roles_by_name = {r["RoleName"]: r for r in self._roles.values()}
        arns = [*self._users, *self._roles]
        self.account_id: str | None = next((a for a in map(account_of, arns) if a), None)
        self._s3_account = self._account_block(services)
        self._vpce_policies = {
            e["VpcEndpointId"]: e.get("PolicyDocument")
            for e in as_list((services.get("ec2_vpc") or {}).get("vpc_endpoints"))
        }
        self._tags = self._tag_index(services)

    # ---------- callers ----------

    def caller(self, principal: str) -> Caller | None:
        """Resolve a user, role, assumed-role session or account root ARN, a service name, or "*"."""
        if principal in ("*", "anonymous"):
            return Caller("*", "anonymous", None, in_snapshot=True)
        if not principal.startswith("arn:"):
            if principal.endswith(".amazonaws.com"):
                return Caller(principal, "service")
            return None
        account = account_of(principal)
        if principal.endswith(":root"):
            return Caller(principal, "root", account)
        parts = _arn_parts(principal)
        resource = parts[5] if len(parts) == 6 else ""
        if parts[2] == "sts" and resource.startswith("assumed-role/"):
            segments = resource.split("/")
            role = self._roles_by_name.get(segments[1]) if len(segments) >= 3 else None
            if role is None:
                return None
            built = self._role_caller(role)
            built.arn, built.kind, built.role_arn = principal, "session", role["Arn"]
            return built
        if principal in self._users:
            return self._user_caller(self._users[principal])
        if principal in self._roles:
            return self._role_caller(self._roles[principal])
        return None

    def _statements(
        self, owner: Mapping[str, Any], inline_key: str, label: str, caller: Caller
    ) -> list[Statement]:
        found: list[Statement] = []
        for inline in as_list(owner.get(inline_key)):
            found += parse_policy(
                inline.get("PolicyDocument"), f"inline policy '{inline['PolicyName']}' of {label}"
            )
        for attached in as_list(owner.get("AttachedManagedPolicies")):
            document = self._managed.get(attached["PolicyArn"])
            if document is None:
                caller.unresolved_policies.append(attached["PolicyArn"])
            else:
                found += parse_policy(document, f"managed policy '{attached['PolicyName']}' of {label}")
        return found

    def _boundary(self, owner: Mapping[str, Any], caller: Caller) -> None:
        arn = (owner.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        if not arn:
            return
        document = self._managed.get(arn)
        if document is None:
            caller.boundary_unresolved = True
        else:
            caller.boundary = parse_policy(document, f"permissions boundary {arn}")

    def _user_caller(self, user: Mapping[str, Any]) -> Caller:
        caller = Caller(
            user["Arn"], "user", account_of(user["Arn"]), name=user["UserName"], user_id=user.get("UserId")
        )
        caller.tags = tags_dict(user.get("Tags"))
        caller.identity = self._statements(user, "UserPolicyList", f"user {user['UserName']}", caller)
        for group_name in as_list(user.get("GroupList")):
            group = self._groups.get(group_name)
            if group is None:
                caller.unresolved_policies.append(f"group {group_name}")
            else:
                caller.identity += self._statements(group, "GroupPolicyList", f"group {group_name}", caller)
        self._boundary(user, caller)
        return caller

    def _role_caller(self, role: Mapping[str, Any]) -> Caller:
        caller = Caller(role["Arn"], "role", account_of(role["Arn"]), name=role["RoleName"])
        caller.tags = tags_dict(role.get("Tags"))
        caller.identity = self._statements(role, "RolePolicyList", f"role {role['RoleName']}", caller)
        self._boundary(role, caller)
        return caller

    # ---------- resources ----------

    def resource(self, arn: str, action: str) -> ResourceInfo:
        """The resource-based policy that applies to `action` on `arn`, if the snapshot has one."""
        info = self._resource(arn, action)
        if info.service:
            data_key = _DATA_SERVICE.get(info.service, info.service)
            data = self._services.get(data_key)
            collected = data is not None and "not_collected" not in data
            owner = account_of(arn) or self.account_id  # S3 ARNs carry no account: assume this account's
            info.knowable = collected and owner == self.account_id
        return info

    def _resource(self, arn: str, action: str) -> ResourceInfo:
        info = ResourceInfo(arn=arn, tags=self._tags.get(arn))
        if not arn.startswith("arn:"):
            return info
        parts = _arn_parts(arn)
        if len(parts) < 6:
            return info
        service, tail = parts[2], parts[5]
        info.owner_account = parts[4] or self.account_id
        service_prefix = action.split(":")[0].lower()

        if service == "s3":
            return self._s3(info, tail)
        if service == "kms" and tail.startswith("key/") and service_prefix == "kms":
            return self._kms(info, tail)
        if service == "iam" and tail.startswith("role/") and action.lower() in _ASSUME_ACTIONS:
            role = self._roles.get(arn)
            info.service, info.needs_resource_grant, info.found = "iam-role", True, role is not None
            if role is not None:
                info.statements = parse_policy(
                    role.get("AssumeRolePolicyDocument"), f"trust policy of role {role['RoleName']}"
                )
            return info
        lookups = {
            "lambda": ("lambda", "functions", "FunctionArn", "Policy"),
            "sqs": ("messaging", "queues", "QueueArn", "Policy"),
            "sns": ("messaging", "topics", "TopicArn", "Policy"),
            "secretsmanager": ("secrets_ssm", "secrets", "ARN", "ResourcePolicy"),
        }
        if service in lookups:
            svc, key, arn_key, policy_key = lookups[service]
            info.service = service
            for item in as_list((self._services.get(svc) or {}).get(key)):
                if _same_resource(service, str(item.get(arn_key) or ""), arn):
                    info.found = True
                    info.statements = parse_policy(
                        item.get(policy_key), f"{service} resource policy of {item[arn_key]}"
                    )
                    break
        return info

    def _s3(self, info: ResourceInfo, tail: str) -> ResourceInfo:
        bucket_name = tail.split("/", 1)[0]
        info.service = "s3"
        info.owner_account = self.account_id
        bucket = next(
            (
                b
                for b in as_list((self._services.get("s3") or {}).get("buckets"))
                if b.get("Name") == bucket_name
            ),
            None,
        )
        if bucket is None:
            return info
        info.found = True
        label = f"bucket {bucket_name}"
        info.statements = parse_policy(bucket.get("Policy"), f"bucket policy of {bucket_name}")
        config = bucket.get("PublicAccessBlockConfiguration") or {}
        account = self._s3_account
        info.restrict_public = bool(
            config.get("RestrictPublicBuckets") or account.get("RestrictPublicBuckets")
        )
        info.ignore_public_acls = bool(config.get("IgnorePublicAcls") or account.get("IgnorePublicAcls"))
        if not info.ignore_public_acls:
            info.statements += self._acl_statements(bucket, label)
        if "/" not in tail:  # bucket-level ARN: the bucket's own tags apply
            info.tags = tags_dict(bucket.get("TagSet"))
        return info

    def _acl_statements(self, bucket: Mapping[str, Any], label: str) -> list[Statement]:
        statements = []
        name = bucket["Name"]
        for grant in as_list((bucket.get("Acl") or {}).get("Grants")):
            who = PUBLIC_ACL_GROUPS.get((grant.get("Grantee") or {}).get("URI", ""))
            if who is None:
                continue
            bucket_actions, object_actions = ACL_ACTIONS.get(grant.get("Permission", ""), ((), ()))
            resources = (f"arn:aws:s3:::{name}",) * bool(bucket_actions) + (f"arn:aws:s3:::{name}/*",) * bool(
                object_actions
            )
            if not resources:
                continue
            # AuthenticatedUsers is any AWS principal; AllUsers adds anonymous callers. Both are "*" here.
            statements.append(
                Statement(
                    "Allow",
                    actions=(*bucket_actions, *object_actions),
                    resources=resources,
                    principal=PrincipalSpec(wildcard=True),
                    sid=f"acl-{who}",
                    source=f"ACL of {label}",
                )
            )
        return statements

    def _kms(self, info: ResourceInfo, tail: str) -> ResourceInfo:
        info.service, info.needs_resource_grant = "kms", True
        key = next(
            (
                k
                for k in as_list((self._services.get("kms") or {}).get("keys"))
                if k.get("Arn") == info.arn or k.get("KeyId") == tail[4:]
            ),
            None,
        )
        if key is None:
            return info
        info.found = True
        info.statements = parse_policy(key.get("Policy"), f"key policy of {tail}")
        for grant in as_list(key.get("Grants")):
            grantee = grant.get("GranteePrincipal")
            operations = tuple(f"kms:{op}" for op in as_list(grant.get("Operations")))
            if grantee and operations:
                info.statements.append(
                    Statement(
                        "Allow",
                        actions=operations,
                        resources=("*",),
                        principal=PrincipalSpec(aws=(grantee,)),
                        source=f"grant on key {tail}",
                    )
                )
        info.tags = tags_dict(key.get("Tags")) if "Tags" in key else info.tags
        return info

    def attached_policies(self, principal: str) -> list[tuple[str, str]]:
        """(name, ARN) of every managed policy a user or role holds, including through groups."""
        owner = self._users.get(principal) or self._roles.get(principal)
        if owner is None:
            return []
        found = [(a["PolicyName"], a["PolicyArn"]) for a in as_list(owner.get("AttachedManagedPolicies"))]
        for group_name in as_list(owner.get("GroupList")):
            group = self._groups.get(group_name) or {}
            found += [
                (a["PolicyName"], a["PolicyArn"]) for a in as_list(group.get("AttachedManagedPolicies"))
            ]
        return found

    def vpc_endpoint_has_custom_policy(self, vpce_id: str) -> bool:
        """True when the endpoint has a policy other than the default allow-all, which is not modelled."""
        if vpce_id not in self._vpce_policies:
            return False
        statements = parse_policy(self._vpce_policies[vpce_id], f"endpoint {vpce_id}")
        full_access = [
            s
            for s in statements
            if s.effect == "Allow" and "*" in s.actions and "*" in s.resources and not s.condition
        ]
        return not full_access or len(statements) > len(full_access)

    # ---------- tags and account settings ----------

    @staticmethod
    def _account_block(services: Mapping[str, Any]) -> Mapping[str, Any]:
        block = (services.get("s3") or {}).get("account_public_access_block")
        return block if isinstance(block, Mapping) else {}

    @staticmethod
    def _tag_index(services: Mapping[str, Any]) -> dict[str, dict[str, str]]:
        index: dict[str, dict[str, str]] = {}
        sources: Iterable[tuple[str, str, tuple[str, ...], str]] = (
            ("ec2_vpc", "instances", ("arn",), "Tags"),
            ("ec2_vpc", "security_groups", ("arn",), "Tags"),
            ("ec2_vpc", "vpcs", ("arn",), "Tags"),
            ("lambda", "functions", ("FunctionArn",), "Tags"),
            ("dynamodb", "tables", ("TableArn",), "Tags"),
            ("kms", "keys", ("Arn",), "Tags"),
            ("rds", "instances", ("DBInstanceArn",), "TagList"),
        )
        for service, key, arn_keys, tag_key in sources:
            for item in as_list((services.get(service) or {}).get(key)):
                arn = next((item[k] for k in arn_keys if item.get(k)), None)
                if arn and tag_key in item:
                    index[arn] = tags_dict(item[tag_key])
        for bucket in as_list((services.get("s3") or {}).get("buckets")):
            if bucket.get("Arn") and "TagSet" in bucket:
                index[bucket["Arn"]] = tags_dict(bucket["TagSet"])
        details = (services.get("iam") or {}).get("authorization_details") or {}
        for key in ("UserDetailList", "RoleDetailList"):
            for item in as_list(details.get(key)):
                if "Tags" in item:
                    index[item["Arn"]] = tags_dict(item["Tags"])
        return index


_ASSUME_ACTIONS = {"sts:assumerole", "sts:tagsession", "sts:setsourceidentity"}
# resource policy service -> the snapshot service that holds its data
_DATA_SERVICE = {"iam-role": "iam", "sqs": "messaging", "sns": "messaging", "secretsmanager": "secrets_ssm"}
