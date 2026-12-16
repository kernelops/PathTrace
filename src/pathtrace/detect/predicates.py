"""The exact logic of the 20 detection rules (phase S5).

Lambda-safe: standard library plus `pathtrace.schemas` and `pathtrace.detect.context`. The same functions run
in the response Lambdas and offline over saved events, so a rule means the same thing in both.

Each predicate takes a normalised `Event` and a `Context` and returns True when the rule fires. The
EventBridge pattern in the rule file is only a coarse pre-filter that runs in AWS; these functions decide.
Every predicate must be at least as strict as its pattern, and `tests/unit/test_detect_rules.py` checks that
on every fixture.

Conventions:

* Calls that failed (`event.error` is set) changed nothing, so state-changing rules ignore them. D10, D11 and
  D12 do not: a refused call from a stolen credential or a burst of refusals is the signal.
* CloudTrail is loose about shapes. Keys are looked up ignoring case, lists may be `{"items": [...]}`, numbers
  may be strings (`IpProtocol` is the number -1), and policy documents may be JSON strings or objects.
* A predicate that needs account facts names them in `needs`. They arrive in the `Context`.
"""

import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pathtrace.detect.context import Context, MissingContext
from pathtrace.schemas import Event

PredicateFn = Callable[[Event, Context], bool]
WORLD = ("0.0.0.0/0", "::/0")
ADMIN_PORTS = (22, 3389)
EMPTY = Context()


@dataclass(frozen=True)
class Predicate:
    name: str
    fn: PredicateFn
    needs: tuple[str, ...] = ()
    doc: str = ""

    def bind(self, ctx: Context | None = None) -> "BoundPredicate":
        """Fix the context. Raises `MissingContext` when it lacks something this predicate needs."""
        ctx = ctx or EMPTY
        missing = ctx.missing(self.needs)
        if missing:
            raise MissingContext(self.name, missing)
        return BoundPredicate(self, ctx)


@dataclass(frozen=True)
class BoundPredicate:
    """A predicate with its context fixed. This satisfies `pathtrace.interfaces.RulePredicate`."""

    predicate: Predicate
    ctx: Context

    def matches(self, event: Event) -> bool:
        return self.predicate.fn(event, self.ctx)


REGISTRY: dict[str, Predicate] = {}


def predicate(*needs: str) -> Callable[[PredicateFn], PredicateFn]:
    def register(fn: PredicateFn) -> PredicateFn:
        if fn.__name__ in REGISTRY:
            raise ValueError(f"predicate {fn.__name__} is registered twice")
        REGISTRY[fn.__name__] = Predicate(fn.__name__, fn, needs, (fn.__doc__ or "").strip())
        return fn

    return register


# ---------- reading CloudTrail's loose shapes ----------


def _ci(mapping: Any, *names: str) -> Any:
    """Look up a key ignoring case. Returns None when absent."""
    if not isinstance(mapping, Mapping):
        return None
    wanted = {n.lower() for n in names}
    for key, value in mapping.items():
        if str(key).lower() in wanted:
            return value
    return None


def _dig(obj: Any, *path: str) -> Any:
    for name in path:
        obj = _ci(obj, name)
        if obj is None:
            return None
    return obj


def _items(value: Any) -> list[Any]:
    """CloudTrail writes lists as arrays or as `{"items": [...]}`, and a single item as a bare object."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        inner = _ci(value, "items")
        return list(inner) if isinstance(inner, list) else [value]
    return list(value) if isinstance(value, list) else [value]


def _is_false(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value.lower() == "false")


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


def _document(value: Any) -> Mapping[str, Any] | None:
    """A policy document given as an object or as a JSON string."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return value if isinstance(value, Mapping) else None


def _statements(doc: Any) -> list[Mapping[str, Any]]:
    parsed = _document(doc)
    return [s for s in _items(_ci(parsed, "Statement")) if isinstance(s, Mapping)]


def _strings(value: Any) -> list[str]:
    return [str(v) for v in _items(value)]


def _allows(statement: Mapping[str, Any]) -> bool:
    return _ci(statement, "Effect") == "Allow"


def _principals(statement: Mapping[str, Any]) -> list[str]:
    principal = _ci(statement, "Principal")
    if principal == "*":
        return ["*"]
    return _strings(_ci(principal, "AWS")) if isinstance(principal, Mapping) else []


def _account_of(arn: str | None) -> str | None:
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else None


def _own_account(event: Event, ctx: Context) -> str | None:
    return ctx.account_id or _account_of(event.actor.arn)


def _principal_key(event: Event) -> str:
    """Who to count as one principal: the role behind a session, otherwise the user."""
    return event.actor.session_issuer or event.actor.arn or event.actor.access_key or event.actor.type


def _call(event: Event, service: str, *operations: str) -> bool:
    """A successful call to one of these operations. Failed calls changed nothing."""
    return event.api.service == service and event.api.operation in operations and event.error is None


def _req(event: Event) -> Mapping[str, Any]:
    return event.request or {}


def _is_ip(text: str | None) -> bool:
    try:
        ipaddress.ip_address(text or "")
    except ValueError:
        return False
    return True


# Addresses that are not on the public internet. The documentation ranges (203.0.113.0/24 and friends) are NOT
# listed: the sanitiser (`scripts/sanitise.py`) replaces real public addresses with them, so committed data
# would never raise D10 or D11 if they were treated as private.
_NOT_PUBLIC = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10",
        "ff00::/8",
    )
)  # fmt: skip


def is_public_ip(text: str | None) -> bool:
    if not _is_ip(text):
        return False
    address = ipaddress.ip_address(text or "")
    return not any(address.version == net.version and address in net for net in _NOT_PUBLIC)


def _lambda_operation(event: Event) -> str:
    """`CreateFunction20150331` is `CreateFunction`: Lambda's management events carry a date and version."""
    return re.sub(r"\d{8}(v\d+)?$", "", event.api.operation)


# ---------- D01, D02, D18: tampering with the evidence ----------


def _management_events_covered(request: Mapping[str, Any]) -> bool:
    classic = _ci(request, "eventSelectors")
    if classic is not None:
        return any(
            _is_true(_ci(s, "includeManagementEvents"))
            and _ci(s, "readWriteType") in (None, "All", "WriteOnly")
            for s in _items(classic)
        )
    advanced = _ci(request, "advancedEventSelectors")
    if advanced is not None:
        for selector in _items(advanced):
            for field in _items(_ci(selector, "fieldSelectors")):
                if _ci(field, "field") == "eventCategory" and "Management" in _strings(_ci(field, "equals")):
                    return True
        return False
    return True  # nothing about management events in this call


@predicate()
def cloudtrail_tampered(event: Event, ctx: Context) -> bool:
    """D01: a trail is stopped or deleted, or its settings are changed so that it records less."""
    if not _call(
        event, "cloudtrail.amazonaws.com", "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"
    ):
        return False
    request = _req(event)
    if event.api.operation in ("StopLogging", "DeleteTrail"):
        return True
    if event.api.operation == "UpdateTrail":
        return _is_false(_ci(request, "isMultiRegionTrail")) or _is_false(
            _ci(request, "enableLogFileValidation")
        )
    return not _management_events_covered(request)


@predicate()
def flow_logs_deleted(event: Event, ctx: Context) -> bool:
    """D02: VPC Flow Logs are deleted."""
    return _call(event, "ec2.amazonaws.com", "DeleteFlowLogs")


@predicate()
def config_recorder_stopped(event: Event, ctx: Context) -> bool:
    """D18: the AWS Config recorder is stopped or deleted, or its delivery channel is deleted."""
    return _call(
        event,
        "config.amazonaws.com",
        "StopConfigurationRecorder",
        "DeleteConfigurationRecorder",
        "DeleteDeliveryChannel",
    )


# ---------- D03: a security group opened to the world ----------


def _rules_in(request: Mapping[str, Any]) -> list[tuple[str | None, Any, Any, Any]]:
    """(cidr, protocol, from_port, to_port) for every rule an Authorize or Modify call adds."""
    found: list[tuple[str | None, Any, Any, Any]] = []

    def add(rule: Any, protocol: Any, low: Any, high: Any) -> None:
        for key in ("cidrIp", "cidrIpv4", "cidrIpv6"):
            cidr = _ci(rule, key)
            if cidr:
                found.append((str(cidr), protocol, low, high))

    permissions = _items(_ci(request, "ipPermissions"))
    for permission in permissions:
        protocol, low, high = (
            _ci(permission, "ipProtocol"),
            _ci(permission, "fromPort"),
            _ci(permission, "toPort"),
        )
        for range_key in ("ipRanges", "ipv6Ranges"):
            for entry in _items(_ci(permission, range_key)):
                add(entry, protocol, low, high)
    if not permissions:  # the simple form: the rule's fields sit at the top level
        add(request, _ci(request, "ipProtocol"), _ci(request, "fromPort"), _ci(request, "toPort"))
    modify = _ci(request, "ModifySecurityGroupRulesRequest")
    for wrapper in _items(_ci(modify, "SecurityGroupRule")):
        rule = _ci(wrapper, "SecurityGroupRule") or wrapper
        add(rule, _ci(rule, "ipProtocol"), _ci(rule, "fromPort"), _ci(rule, "toPort"))
    return found


def _covers_admin_port(protocol: Any, low: Any, high: Any) -> bool:
    if str(protocol) in ("-1", "all"):
        return True
    if str(protocol).lower() not in ("tcp", "6"):
        return False
    try:
        return any(int(low) <= port <= int(high) for port in ADMIN_PORTS)
    except (TypeError, ValueError):
        return False


def world_admin_rules(request: Mapping[str, Any]) -> list[tuple[str, Any, Any, Any]]:
    """(cidr, protocol, from_port, to_port) of each rule in an Authorize or Modify request that opens an
    admin port (or all ports) to the world. The response plane uses it to find what to revoke."""
    return [
        (cidr, p, lo, hi)
        for cidr, p, lo, hi in _rules_in(request)
        if cidr in WORLD and _covers_admin_port(p, lo, hi)
    ]


@predicate()
def sg_world_admin_port(event: Event, ctx: Context) -> bool:
    """D03: a security group rule opens 22 or 3389 (or all ports) to 0.0.0.0/0 or ::/0."""
    if not _call(event, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
        return False
    return bool(world_admin_rules(_req(event)))


# ---------- D04: S3 made public ----------

_BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_PUBLIC_ACLS = ("public-read", "public-read-write", "authenticated-read")
_PUBLIC_GROUPS = ("AllUsers", "AuthenticatedUsers")


@predicate()
def public_access_exposed(event: Event, ctx: Context) -> bool:
    """D04: Block Public Access is weakened or removed, or a bucket policy or ACL makes a bucket public."""
    if not _call(
        event,
        "s3.amazonaws.com",
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock",
        "DeletePublicAccessBlock",
        "PutPublicAccessBlock",
        "PutAccountPublicAccessBlock",
        "DeleteAccountPublicAccessBlock",
        "PutBucketPolicy",
        "PutBucketAcl",
    ):
        return False
    op, request = event.api.operation, _req(event)
    if op.startswith("Delete"):
        return True
    if op.startswith("Put") and "PublicAccessBlock" in op:
        config = _ci(request, "PublicAccessBlockConfiguration")
        return any(not _is_true(_ci(config, flag)) for flag in _BPA_FLAGS)
    if op == "PutBucketPolicy":
        policy = _ci(request, "bucketPolicy", "policy")
        return any(
            _allows(s) and "*" in _principals(s) and _ci(s, "Condition") is None for s in _statements(policy)
        )
    acl = str(_ci(request, "x-amz-acl") or "")
    grants = _items(_dig(request, "AccessControlPolicy", "AccessControlList", "Grant"))
    grantee_uris = [str(_dig(g, "Grantee", "URI") or "") for g in grants]
    return acl in _PUBLIC_ACLS or any(uri.endswith(_PUBLIC_GROUPS) for uri in grantee_uris)


# ---------- D05 to D08: changes to who can do what ----------


def _user_name(arn: str | None) -> str | None:
    match = re.search(r":user/(?:.*/)?([^/]+)$", arn or "")
    return match.group(1) if match else None


@predicate()
def credentials_for_another_user(event: Event, ctx: Context) -> bool:
    """D05: a new IAM user, or an access key or login profile created for a different user."""
    if not _call(event, "iam.amazonaws.com", "CreateUser", "CreateAccessKey", "CreateLoginProfile"):
        return False
    if event.api.operation == "CreateUser":
        return True
    target = _ci(_req(event), "userName")
    return bool(target) and target != _user_name(event.actor.arn)  # no userName means the caller's own key


_FULL_ACCESS = ("/AdministratorAccess", "/IAMFullAccess")


def _full_admin(doc: Any) -> bool:
    for statement in _statements(doc):
        actions, resources = _strings(_ci(statement, "Action")), _strings(_ci(statement, "Resource"))
        if _allows(statement) and ("*" in actions or "*:*" in actions) and "*" in resources:
            return True
    return False


@predicate()
def admin_policy_attached(event: Event, ctx: Context) -> bool:
    """D06: an administrator-level managed policy is attached, or an inline policy allows everything."""
    if _call(event, "iam.amazonaws.com", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
        return str(_ci(_req(event), "policyArn") or "").endswith(_FULL_ACCESS)
    if _call(event, "iam.amazonaws.com", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"):
        return _full_admin(_ci(_req(event), "policyDocument"))
    return False


def _widens(doc: Any) -> bool:
    for statement in _statements(doc):
        actions, resources = _strings(_ci(statement, "Action")), _strings(_ci(statement, "Resource"))
        broad = "*" in actions or "*:*" in actions or "iam:*" in actions
        if _allows(statement) and broad and "*" in resources:
            return True
    return False


@predicate()
def policy_version_widened(event: Event, ctx: Context) -> bool:
    """D07: a new default policy version allows everything, or all of IAM, on every resource.

    The event alone cannot compare with the previous version, so "widens" means "is now this broad".
    """
    if not _call(event, "iam.amazonaws.com", "CreatePolicyVersion"):
        return False
    request = _req(event)
    return _is_true(_ci(request, "setAsDefault")) and _widens(_ci(request, "policyDocument"))


_GUARDS = ("sts:ExternalId", "aws:PrincipalOrgID")


@predicate()
def trust_policy_widened(event: Event, ctx: Context) -> bool:
    """D08: a role's trust policy now lets in anyone, or another account with no ExternalId or org guard."""
    if not _call(event, "iam.amazonaws.com", "UpdateAssumeRolePolicy"):
        return False
    own = _own_account(event, ctx)
    for statement in _statements(_ci(_req(event), "policyDocument")):
        if not _allows(statement):
            continue
        guarded = any(
            key.lower() in (g.lower() for g in _GUARDS)
            for block in (_ci(statement, "Condition") or {}).values()
            if isinstance(block, Mapping)
            for key in block
        )
        for principal in _principals(statement):
            account = principal if principal.isdigit() else _account_of(principal)
            if principal == "*" or (account and account != own and not guarded):
                return True
    return False


# ---------- D09 to D11: who is using valid accounts, and from where ----------


@predicate()
def root_or_no_mfa_login(event: Event, ctx: Context) -> bool:
    """D09: the root user does anything, or an IAM user signs in to the console without MFA."""
    if event.actor.type == "Root":
        return True
    if event.api.operation != "ConsoleLogin" or event.actor.type != "IAMUser":
        return False
    success = _ci(event.response, "ConsoleLogin") == "Success"
    return success and str(_ci(event.additional, "MFAUsed")).lower() == "no"


@predicate("otx_pulses")
def otx_listed_address(event: Event, ctx: Context) -> bool:
    """D10: a sign-in or API call comes from a public address that OTX lists in at least one pulse."""
    ip = str(event.src_ip) if event.src_ip else None
    return is_public_ip(ip) and (ctx.otx_pulses or {}).get(str(ip), 0) >= 1


_INSTANCE_SESSION = re.compile(r":assumed-role/[^/]+/(i-[0-9a-f]{8,17})$")


@predicate("instance_ips")
def instance_credentials_off_instance(event: Event, ctx: Context) -> bool:
    """D11: an instance role's credentials are used from an address that does not belong to that instance.

    An instance whose addresses are not listed is treated as having none, so its credentials used anywhere
    raise the alert until the next snapshot lists them.
    """
    match = _INSTANCE_SESSION.search(event.actor.arn or "")
    ip = str(event.src_ip) if event.src_ip else None
    if match is None or not _is_ip(ip):  # a service name or "AWS Internal" is not an address
        return False
    return ip not in (ctx.instance_ips or {}).get(match.group(1), frozenset())


# ---------- D12, D13, D19: reconnaissance and reading data ----------

_DENIED = (
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
    "AuthFailure",
)
_DISCOVERY = ("List", "Describe", "Get")


@predicate()
def recon_call(event: Event, ctx: Context) -> bool:
    """D12 (counted in a window): a refused call, or a List, Describe or Get call. Read-only calls are not
    delivered to EventBridge, so this rule runs offline over Athena results and saved events."""
    if event.error is not None:
        return str(event.error.code) in _DENIED
    if event.api.service == "s3.amazonaws.com" and event.api.operation == "GetObject":
        return False  # reading objects is data access (D19), not a look around the account
    return event.api.operation.startswith(_DISCOVERY)


@predicate("secret_readers")
def secret_read_by_unusual_principal(event: Event, ctx: Context) -> bool:
    """D13: a secret or an encrypted parameter is read by a principal that does not normally read them.

    A burst needs a count, which a single event cannot give. The real-time rule fires on the first unusual
    read; counting is left to the alert history.
    """
    request = _req(event)
    secret = _call(event, "secretsmanager.amazonaws.com", "GetSecretValue", "BatchGetSecretValue")
    parameter = _call(
        event, "ssm.amazonaws.com", "GetParameter", "GetParameters", "GetParametersByPath"
    ) and _is_true(_ci(request, "withDecryption"))
    return (secret or parameter) and _principal_key(event) not in (ctx.secret_readers or frozenset())


def _bucket_of(event: Event) -> str | None:
    named = _ci(_req(event), "bucketName")
    if named:
        return str(named)
    for arn in event.resources:
        if arn.startswith("arn:aws:s3:::"):
            return arn.removeprefix("arn:aws:s3:::").split("/")[0]
    return None


@predicate("sensitive_buckets")
def sensitive_object_read(event: Event, ctx: Context) -> bool:
    """D19 (counted in a window): an object is read from a classified bucket. S3 data events are not
    delivered to EventBridge by default, so this rule runs offline over Athena results."""
    return _call(event, "s3.amazonaws.com", "GetObject") and _bucket_of(event) in (
        ctx.sensitive_buckets or frozenset()
    )


# ---------- D14, D15, D16, D17, D20 ----------


_SHARE_KEYS = ("group", "groups", "groupname", "usergroup", "usergroups", "userid", "userids")


def _shared_outside(request: Mapping[str, Any], own: str | None) -> bool:
    """Does an attribute change add the whole world, or an account other than our own?"""
    added: Any = None
    for key in ("createVolumePermission", "launchPermission"):
        block = _ci(request, key)
        if block is not None:
            added = _ci(block, "add")
            if added is None:
                return False  # only removals
    if added is None and _ci(request, "valuesToAdd") is not None:  # RDS snapshot sharing
        values = _strings(_ci(request, "valuesToAdd"))
        return any(v == "all" or (v.isdigit() and v != own) for v in values)
    if added is None and str(_ci(request, "operationType")).lower() == "add":
        added = request
    if added is None:
        return False
    found: list[Any] = []

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            for key, value in node.items():
                if str(key).lower() in _SHARE_KEYS:
                    found.extend(_strings(value))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(added)
    return any(str(v) == "all" or (str(v).isdigit() and str(v) != own) for v in found)


@predicate()
def snapshot_shared_outside(event: Event, ctx: Context) -> bool:
    """D14: a snapshot, an image or an RDS snapshot is shared with everyone or with another account."""
    if not (
        _call(event, "ec2.amazonaws.com", "ModifySnapshotAttribute", "ModifyImageAttribute")
        or _call(event, "rds.amazonaws.com", "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute")
    ):
        return False
    return _shared_outside(_req(event), _own_account(event, ctx))


@predicate()
def kms_key_disabled_or_deleted(event: Event, ctx: Context) -> bool:
    """D15: a KMS key is disabled or scheduled for deletion."""
    return _call(event, "kms.amazonaws.com", "DisableKey", "ScheduleKeyDeletion")


def _function_matches(name: Any, privileged: frozenset[str]) -> bool:
    text = str(name or "")
    return bool(text) and any(
        text == p or p.endswith(f":function:{text}") or text.endswith(f":function:{p}") for p in privileged
    )


@predicate("privileged_roles", "privileged_functions")
def privileged_lambda_change(event: Event, ctx: Context) -> bool:
    """D16: a function made or re-pointed at a privileged role, or a privileged function's code changes."""
    if event.api.service != "lambda.amazonaws.com" or event.error is not None:
        return False
    operation, request = _lambda_operation(event), _req(event)
    if operation in ("CreateFunction", "UpdateFunctionConfiguration"):
        return str(_ci(request, "role") or "") in (ctx.privileged_roles or frozenset())
    if operation == "UpdateFunctionCode":
        return _function_matches(_ci(request, "functionName"), ctx.privileged_functions or frozenset())
    return False


@predicate()
def imdsv1_allowed(event: Event, ctx: Context) -> bool:
    """D17: an instance's metadata options are changed so that IMDSv1 requests are accepted."""
    if not _call(event, "ec2.amazonaws.com", "ModifyInstanceMetadataOptions"):
        return False
    request = _req(event)
    return _ci(request, "httpTokens") == "optional" and _ci(request, "httpEndpoint") != "disabled"


@predicate()
def unauthenticated_entrypoint(event: Event, ctx: Context) -> bool:
    """D20: a Function URL or an API route is set to need no authentication, or an authorizer is deleted."""
    request = _req(event)
    if (
        event.api.service == "lambda.amazonaws.com"
        and event.error is None
        and _lambda_operation(event) in ("CreateFunctionUrlConfig", "UpdateFunctionUrlConfig")
    ):
        return str(_ci(request, "authType")).upper() == "NONE"
    if _call(event, "apigateway.amazonaws.com", "CreateRoute", "UpdateRoute", "PutMethod", "UpdateMethod"):
        return str(_ci(request, "authorizationType")).upper() == "NONE"
    return _call(event, "apigateway.amazonaws.com", "DeleteAuthorizer")


def resolve(name: str) -> Predicate:
    """The predicate with this name. Rule files may only name predicates in this module."""
    try:
        return REGISTRY[name]
    except KeyError:
        raise KeyError(f"no predicate named {name!r}") from None
