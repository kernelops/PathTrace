"""The patch language: 14 typed operations (phase S7, task S7.1; plan section 13.2, build.md Phase 8 step 1).

This is the format that handoff H9 freezes. A patch is `TypedPatch`: the shared `Patch` contract with `ops`
narrowed to a discriminated union of the 14 operations, one to five of them. Anything outside the union is
rejected by validation before the verifier runs, so a generator (the baseline or the LLM agent) cannot ask for
more than these 14 things.

What the language cannot say, on purpose:

* **No operation deletes a resource.** There is no delete, terminate or detach. A fix narrows a policy, closes
  a rule, turns a setting on, or replaces a document.
* **No operation widens access.** `lambda.url.set_auth` only accepts `AWS_IAM`, `apigw.require_authorizer`
  refuses `NONE`, `iam.policy.restrict_resource` refuses a bare `*`, and nothing adds a CIDR
  (`sg.replace_cidr` swaps a CIDR for a narrower one, which the verifier's V2 and V4 check).
* **Text fields are short and printable.** Names and ARNs cannot hold spaces or control characters, so a
  hostile string in the account cannot carry a sentence into a patch.

Operations name things the way the account does (a role name or an ARN, a bucket name, a security group id).
`touches()` lists what each operation changes, in the same terms, for the verifier's blast-radius check (V4).
"""

import ipaddress
from typing import Annotated, Any, Literal, Self, get_args

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from pathtrace.schemas import Patch

# A name or ARN from the account: no whitespace, no control characters, not empty, not huge.
Ident = Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\s\x00-\x1f\x7f]+$")]
SecurityGroupId = Annotated[str, StringConstraints(pattern=r"^sg-[A-Za-z0-9]{1,32}$")]
InstanceId = Annotated[str, StringConstraints(pattern=r"^i-[A-Za-z0-9]{1,32}$")]
SnapshotOrImageId = Annotated[str, StringConstraints(pattern=r"^(snap|ami)-[A-Za-z0-9]{1,32}$")]
Port = Annotated[int, Field(ge=0, le=65535)]
# An API route key: "GET /orders", "ANY /x/{id}" or "$default".
RouteKey = Annotated[
    str, StringConstraints(max_length=256, pattern=r"^(\$default|[A-Za-z]+ /[^\s\x00-\x1f]*)$")
]
MAX_RESOURCES = 20


def _network(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ValueError(f"{value!r} is not a CIDR block") from exc


Cidr = Annotated[str, AfterValidator(_network)]
MAX_TRUST_STATEMENTS = 20


class _Op(BaseModel):
    """Base of every operation. Unknown fields are refused, so a typo fails loudly."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    def touches(self) -> tuple[str, ...]:
        """Names of the resources this operation changes (a security group id, a role name, a bucket...)."""
        raise NotImplementedError


class _StatementRef(_Op):
    """Picks one statement of a policy, by `Sid` or, for a statement with no `Sid`, by its position."""

    sid: Ident | None = None
    index: Annotated[int, Field(ge=0, le=999)] | None = None

    @model_validator(mode="after")
    def _one_selector(self) -> Self:
        if (self.sid is None) == (self.index is None):
            raise ValueError("give exactly one of sid and index")
        return self


class _RuleMatch(_Op):
    """Names one ingress rule of a security group, the way `describe-security-groups` shows it."""

    sg: SecurityGroupId
    protocol: Literal["tcp", "udp", "-1"] = "tcp"
    port: Port | None = None
    to_port: Port | None = None

    @model_validator(mode="after")
    def _ports(self) -> Self:
        if self.protocol == "-1":
            if self.port is not None or self.to_port is not None:
                raise ValueError("a rule for all protocols has no port")
            return self
        if self.port is None:
            raise ValueError("a tcp or udp rule needs a port")
        if self.to_port is not None and self.to_port < self.port:
            raise ValueError("to_port is below port")
        return self

    @property
    def last_port(self) -> int | None:
        """The end of the port range: `to_port`, or `port` for a single port."""
        return self.to_port if self.to_port is not None else self.port


class SgRevokeIngress(_RuleMatch):
    op: Literal["sg.revoke_ingress"]
    cidr: Cidr

    def touches(self) -> tuple[str, ...]:
        return (self.sg,)


class SgReplaceCidr(_RuleMatch):
    op: Literal["sg.replace_cidr"]
    old_cidr: Cidr
    new_cidr: Cidr

    @model_validator(mode="after")
    def _narrower(self) -> Self:
        old, new = ipaddress.ip_network(self.old_cidr), ipaddress.ip_network(self.new_cidr)
        if old.version != new.version or not new.subnet_of(old) or new == old:  # type: ignore[arg-type]
            raise ValueError("new_cidr must be a smaller block inside old_cidr")
        return self

    def touches(self) -> tuple[str, ...]:
        return (self.sg,)


class IamPolicyRemoveStatement(_StatementRef):
    """Remove one statement. With `actions`, remove only those actions from it and keep the rest."""

    op: Literal["iam.policy.remove_statement"]
    principal: Ident  # a user, role or group, by name or ARN
    policy: Ident  # an inline policy name, or a customer-managed policy name or ARN
    actions: list[Ident] | None = Field(default=None, min_length=1, max_length=10)

    def touches(self) -> tuple[str, ...]:
        return (self.principal, self.policy)


class IamPolicyRestrictResource(_StatementRef):
    op: Literal["iam.policy.restrict_resource"]
    principal: Ident
    policy: Ident
    new_resources: list[Ident] = Field(min_length=1, max_length=MAX_RESOURCES)

    @field_validator("new_resources")
    @classmethod
    def _narrow(cls, values: list[str]) -> list[str]:
        if any(v in ("*", "arn:aws:*", "arn:*") for v in values):
            raise ValueError("a restricted resource cannot be '*'")
        return values

    def touches(self) -> tuple[str, ...]:
        return (self.principal, self.policy)


class IamRoleSetTrust(_Op):
    """Replace a role's trust policy. The whole document is given, so it can be linted (V5)."""

    op: Literal["iam.role.set_trust"]
    role: Ident
    trust_policy: dict[str, Any]

    @field_validator("trust_policy")
    @classmethod
    def _document(cls, doc: dict[str, Any]) -> dict[str, Any]:
        statements = doc.get("Statement")
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list) or not 1 <= len(statements) <= MAX_TRUST_STATEMENTS:
            raise ValueError(f"a trust policy needs 1 to {MAX_TRUST_STATEMENTS} statements")
        if not all(isinstance(s, dict) and s.get("Effect") in ("Allow", "Deny") for s in statements):
            raise ValueError("every trust statement needs an Effect of Allow or Deny")
        return doc

    def touches(self) -> tuple[str, ...]:
        return (self.role,)


class IamRoleAttachPolicy(_Op):
    op: Literal["iam.role.attach_policy"]
    role: Ident
    policy: Ident  # a managed policy name or ARN

    def touches(self) -> tuple[str, ...]:
        return (self.role, self.policy)


class IamBoundarySet(_Op):
    op: Literal["iam.boundary.set"]
    principal: Ident  # a user or a role
    boundary_policy: Ident  # a managed policy name or ARN

    def touches(self) -> tuple[str, ...]:
        return (self.principal,)


class S3SetPublicAccessBlock(_Op):
    """Turn on all four Block Public Access settings for a bucket."""

    op: Literal["s3.set_public_access_block"]
    bucket: Ident

    def touches(self) -> tuple[str, ...]:
        return (self.bucket,)


class S3RemovePolicyStatement(_StatementRef):
    op: Literal["s3.remove_policy_statement"]
    bucket: Ident

    def touches(self) -> tuple[str, ...]:
        return (self.bucket,)


class Ec2RequireImdsv2(_Op):
    op: Literal["ec2.require_imdsv2"]
    instance: InstanceId

    def touches(self) -> tuple[str, ...]:
        return (self.instance,)


class LambdaUrlSetAuth(_Op):
    op: Literal["lambda.url.set_auth"]
    function: Ident  # a function name or ARN
    auth_type: Literal["AWS_IAM"] = "AWS_IAM"

    def touches(self) -> tuple[str, ...]:
        return (self.function,)


class ApigwRequireAuthorizer(_Op):
    op: Literal["apigw.require_authorizer"]
    api: Ident  # an API id or name
    route: RouteKey
    authorization_type: Literal["AWS_IAM", "JWT", "CUSTOM", "COGNITO_USER_POOLS"] = "AWS_IAM"

    def touches(self) -> tuple[str, ...]:
        return (self.api,)


class EbsUnshareSnapshot(_Op):
    """Stop sharing a snapshot (`snap-...`) or an image (`ami-...`) with everyone."""

    op: Literal["ebs.unshare_snapshot"]
    resource: SnapshotOrImageId

    def touches(self) -> tuple[str, ...]:
        return (self.resource,)


class KmsKeyPolicyRemoveStatement(_StatementRef):
    op: Literal["kms.key_policy.remove_statement"]
    key: Ident  # a key id or ARN

    def touches(self) -> tuple[str, ...]:
        return (self.key,)


Op = Annotated[
    SgRevokeIngress
    | SgReplaceCidr
    | IamPolicyRemoveStatement
    | IamPolicyRestrictResource
    | IamRoleSetTrust
    | IamRoleAttachPolicy
    | IamBoundarySet
    | S3SetPublicAccessBlock
    | S3RemovePolicyStatement
    | Ec2RequireImdsv2
    | LambdaUrlSetAuth
    | ApigwRequireAuthorizer
    | EbsUnshareSnapshot
    | KmsKeyPolicyRemoveStatement,
    Field(discriminator="op"),
]

OPERATIONS: tuple[type[_Op], ...] = (
    SgRevokeIngress,
    SgReplaceCidr,
    IamPolicyRemoveStatement,
    IamPolicyRestrictResource,
    IamRoleSetTrust,
    IamRoleAttachPolicy,
    IamBoundarySet,
    S3SetPublicAccessBlock,
    S3RemovePolicyStatement,
    Ec2RequireImdsv2,
    LambdaUrlSetAuth,
    ApigwRequireAuthorizer,
    EbsUnshareSnapshot,
    KmsKeyPolicyRemoveStatement,
)
OP_NAMES: tuple[str, ...] = tuple(get_args(cls.model_fields["op"].annotation)[0] for cls in OPERATIONS)
NETWORK_OPS = frozenset({"sg.revoke_ingress", "sg.replace_cidr", "ec2.require_imdsv2"})


class TypedPatch(Patch):
    """A patch whose operations are all among the 14. Validate every patch from outside through this class."""

    ops: list[Op] = Field(min_length=1, max_length=5)  # type: ignore[assignment]


def parse_patch(data: Any) -> TypedPatch:
    """A `TypedPatch` from a dict, JSON text or the loose `Patch`. Raises `ValueError` when it is invalid."""
    if isinstance(data, Patch):
        data = data.model_dump(mode="python")
    if isinstance(data, (str, bytes)):
        return TypedPatch.model_validate_json(data)
    return TypedPatch.model_validate(data)
