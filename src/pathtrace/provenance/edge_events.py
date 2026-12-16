"""Which CloudTrail event creates or changes which graph edge, and how to match one to the other.

This is the pure core of the provenance engine (plan section 10.1). It has no AWS dependency: given
a graph edge it says what event names to look for and how to recognise the event that made the edge
true; given an event it says which edges that event would create or change (used by correlation, H11).

An edge carries `type`, `src`, `dst`, `key`, `attrs` and `evidence` (the raw AWS JSON it was built
from). We read a stable resource identifier out of that evidence to match against an event's affected
resources and request parameters.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pathtrace.schemas import Edge, Event

# ---------------------------------------------------------------------------
# For each edge kind: the event names that create or change it. Re-checked against the plan's
# section 10.1 table. The first list element is only documentation order; order does not matter.
# ---------------------------------------------------------------------------
SG_INGRESS = [
    "AuthorizeSecurityGroupIngress",
    "ModifySecurityGroupRules",
    "RevokeSecurityGroupIngress",
    "CreateSecurityGroup",
]
INSTANCE_ATTACH = [
    "RunInstances",
    "ModifyInstanceAttribute",
    "AssociateIamInstanceProfile",
    "ReplaceIamInstanceProfileAssociation",
]
IDENTITY_PERMS = [
    "AttachRolePolicy",
    "PutRolePolicy",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachGroupPolicy",
    "PutGroupPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "PutRolePermissionsBoundary",
]
TRUST = ["CreateRole", "UpdateAssumeRolePolicy"]
BUCKET_EXPOSE = [
    "PutBucketPolicy",
    "PutBucketAcl",
    "DeleteBucketPolicy",
    "DeletePublicAccessBlock",
    "PutPublicAccessBlock",
    "PutAccountPublicAccessBlock",
]
KEY_USE = ["PutKeyPolicy", "CreateGrant", "CreateKey"]
FUNCTION_EXPOSE = [
    "CreateFunctionUrlConfig",
    "UpdateFunctionUrlConfig",
    "AddPermission",
    "AddPermission20150331",
]
API_EXPOSE = ["CreateApi", "UpdateApi", "CreateRoute", "UpdateRoute", "DeleteAuthorizer"]
SNAPSHOT_SHARE = ["ModifySnapshotAttribute", "ModifyImageAttribute"]
IMDS = ["ModifyInstanceMetadataOptions", "RunInstances"]
LAMBDA_ROLE = ["CreateFunction", "CreateFunction20150331", "UpdateFunctionConfiguration"]


@dataclass(frozen=True)
class EdgePlan:
    """How to find the event behind one edge: the event names to ask for, and the resource to match."""

    event_names: tuple[str, ...]
    resource: str | None  # the id/name to look for in an event's resources or request parameters
    note: str = ""


# ---------------------------------------------------------------------------
# Pull a stable AWS identifier out of an edge. Prefer the raw evidence (real ids like sg-0123 or an
# ARN); fall back to the node-id suffix (a name like "pt-web").
# ---------------------------------------------------------------------------
_ID_KEYS = (
    "GroupId",
    "groupId",
    "InstanceId",
    "instanceId",
    "SnapshotId",
    "snapshotId",
    "ImageId",
    "imageId",
    "ApiId",
    "apiId",
    "KeyId",
    "keyId",
    "FunctionName",
    "functionName",
    "RoleName",
    "roleName",
    "UserName",
    "userName",
    "bucketName",
    "BucketName",
    "Name",
    "Arn",
    "arn",
)


def _deep_find(blob: Any, keys: Iterable[str]) -> str | None:
    """First string value under any of `keys`, searching nested dicts and lists."""
    keyset = set(keys)
    stack = [blob]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            for k, v in item.items():
                if k in keyset and isinstance(v, str) and v:
                    return v
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)
    return None


def node_name(node_id: str) -> str:
    """Strip the type prefix: "role:web-role" -> "web-role", "internet" -> "internet"."""
    return node_id.split(":", 1)[1] if ":" in node_id else node_id


def subject_end(edge: Edge) -> str:
    """Which end of the edge is the resource the creating event acts on.

    For most edges it is the destination (the role, bucket, key, security group). For "uses" it is
    the source (the instance or function that was given the role), and for escalation it is the
    source principal whose permission was granted.
    """
    if edge.type in ("uses", "can-become"):
        return edge.src
    return edge.dst


def resource_of(edge: Edge, nodes: Mapping[str, Any] | None = None) -> str | None:
    """The identifier to match an event against: a real AWS id (sg-0123, i-0abc, an ARN) pulled from
    the subject node's evidence or the edge's own evidence, else the subject node's name."""
    end = subject_end(edge)
    node = (nodes or {}).get(end)
    node_evidence = getattr(node, "evidence", None) if node is not None else None
    for blob in ({"evidence": node_evidence}, {"attrs": edge.attrs, "evidence": edge.evidence}):
        found = _deep_find(blob, _ID_KEYS)
        if found:
            return found
    return node_name(end)


def plan_for(edge: Edge, nodes: Mapping[str, Any] | None = None) -> EdgePlan:
    """What to look for to explain this edge. Returns the event names and the resource to match."""
    t, dst = edge.type, edge.dst
    names: tuple[str, ...]
    if t == "reaches" and dst.startswith("sg:"):
        names = tuple(SG_INGRESS)
    elif t == "attached-to":
        names = tuple(INSTANCE_ATTACH)
    elif t == "uses" and dst.startswith("role:") and edge.src.startswith("lambda:"):
        names = tuple(LAMBDA_ROLE)
    elif t == "uses":
        names = tuple(INSTANCE_ATTACH)
    elif t in ("has-policy", "can-access"):
        names = tuple(IDENTITY_PERMS)
    elif t == "can-assume":
        names = tuple(TRUST)
    elif t == "can-become":
        names = tuple(IDENTITY_PERMS + TRUST)  # escalation rests on a permission or trust grant
    elif t == "decrypts":
        names = tuple(KEY_USE)
    elif t == "exposes" and dst.startswith("s3:"):
        names = tuple(BUCKET_EXPOSE)
    elif t == "exposes" and dst.startswith(("snapshot:", "ami:")):
        names = tuple(SNAPSHOT_SHARE)
    elif t == "exposes" and dst.startswith("lambda:"):
        names = tuple(FUNCTION_EXPOSE)
    elif t == "exposes" and dst.startswith("api:"):
        names = tuple(API_EXPOSE)
    else:
        names = ()
    return EdgePlan(event_names=names, resource=resource_of(edge, nodes))


# ---------------------------------------------------------------------------
# Matching an event to an edge.
# ---------------------------------------------------------------------------
def _event_mentions(event: Event, needle: str) -> bool:
    """True if the id/name appears in the event's affected resources or anywhere in its request."""
    if not needle:
        return False
    for arn in event.resources:
        if needle in arn:
            return True
    return _contains(event.request, needle) or _contains(event.response, needle)


def _contains(blob: Any, needle: str) -> bool:
    stack = [blob]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if needle in item:
                return True
        elif isinstance(item, Mapping):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def event_matches_edge(event: Event, edge: Edge, nodes: Mapping[str, Any] | None = None) -> bool:
    """Would this event have created or changed this edge?"""
    plan = plan_for(edge, nodes)
    if event.api.operation not in plan.event_names:
        return False
    if plan.resource is None:
        return True
    return _event_mentions(event, plan.resource)


# Account-wide events (no single resource) still matter for some edges, e.g. an account-level
# public-access-block change affects every bucket-expose edge.
_ACCOUNT_WIDE = {"PutAccountPublicAccessBlock", "DeletePublicAccessBlock", "PutPublicAccessBlock"}


def match_event_to_edge(
    event: Event, edges: Iterable[Edge], nodes: Mapping[str, Any] | None = None
) -> list[Edge]:
    """Every edge this event would create or change. Used in reverse for correlation (H11)."""
    out: list[Edge] = []
    for edge in edges:
        plan = plan_for(edge, nodes)
        if event.api.operation not in plan.event_names:
            continue
        if event.api.operation in _ACCOUNT_WIDE or plan.resource is None:
            out.append(edge)
        elif _event_mentions(event, plan.resource):
            out.append(edge)
    return out


# ---------------------------------------------------------------------------
# Origin: did the change come from our Terraform, a person at the console/CLI, or other automation?
# ---------------------------------------------------------------------------
_IAC_AGENTS = (
    re.compile(r"terraform", re.I),
    re.compile(r"aws-sam", re.I),
    re.compile(r"cloudformation", re.I),
)
_CONSOLE = re.compile(r"console\.amazonaws\.com|signin\.amazonaws\.com|AWS Internal", re.I)
_CLI = re.compile(r"aws-cli", re.I)


@dataclass
class OriginGuess:
    origin: str  # "iac" | "manual" | "automation"
    drift: bool  # a manual change to something our Terraform manages


def classify_origin(event: Event, deployer_arns: Iterable[str] = ()) -> OriginGuess:
    agent = str(event.user_agent or "")
    actor = event.actor.arn or ""
    is_deployer = any(d and d in actor for d in deployer_arns)
    if any(p.search(agent) for p in _IAC_AGENTS) or (is_deployer and "terraform" in agent.lower()):
        return OriginGuess("iac", drift=False)
    if _CONSOLE.search(agent) or _CLI.search(agent):
        # A person changed something by hand. In this project the resources are built by Terraform,
        # so a by-hand change is drift from the IaC baseline (unless the deployer itself did it).
        return OriginGuess("manual", drift=not is_deployer)
    return OriginGuess("automation", drift=False)
