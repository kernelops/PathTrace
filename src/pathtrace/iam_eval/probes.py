"""Probe generator for the evaluator-versus-simulator cross-check (metric M3, task S3.2).

A probe is one (principal, action, resource) question. Nishant runs the probe file through
`iam:SimulatePrincipalPolicy` (handoff H5, task N4.5) and sends back the answers (handoff H6).
`crosscheck.py` compares them with the evaluator.

The probe file is JSON:

    {"version": 1, "context": {"aws:SecureTransport": true, ...},
     "probes": [{"id": "p0001", "principal": "arn:...", "action": "s3:GetObject", "resource": "arn:...",
                 "resource_policy": {...} | null, "resource_policy_omitted": false}]}

`context` is the request context the evaluator assumes. The runner must pass the same values to the
simulator, or the two engines are answering different questions.

Probes are generated from a sanitised snapshot, so ARNs carry the placeholder account id. The runner
swaps in the real one before calling AWS and never writes it back.
"""

import json
import random
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from pathtrace.iam_eval.evaluate import DEFAULT_CONTEXT
from pathtrace.iam_eval.model import parse_policy
from pathtrace.posture.helpers import as_list
from pathtrace.schemas import Snapshot

FORMAT_VERSION = 1

# Actions to ask about, by the kind of resource they act on. "any" actions take no resource ("*").
ACTIONS: dict[str, tuple[str, ...]] = {
    "object": (
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:GetObjectAcl",
        "s3:PutObjectAcl",
        "s3:GetObjectTagging",
    ),
    "bucket": (
        "s3:ListBucket",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:DeleteBucket",
        "s3:GetBucketAcl",
        "s3:PutBucketAcl",
        "s3:PutBucketPublicAccessBlock",
        "s3:ListBucketVersions",
    ),
    "role": (
        "iam:GetRole",
        "iam:PassRole",
        "iam:UpdateAssumeRolePolicy",
        "iam:AttachRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRole",
        "sts:AssumeRole",
    ),
    "user": (
        "iam:GetUser",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy",
        "iam:DeleteUser",
    ),
    "policy": ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:GetPolicy", "iam:DeletePolicy"),
    "key": (
        "kms:Decrypt",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:DescribeKey",
        "kms:CreateGrant",
        "kms:PutKeyPolicy",
    ),
    "function": (
        "lambda:InvokeFunction",
        "lambda:UpdateFunctionCode",
        "lambda:GetFunction",
        "lambda:DeleteFunction",
        "lambda:AddPermission",
        "lambda:UpdateFunctionConfiguration",
    ),
    "table": (
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:Scan",
        "dynamodb:Query",
        "dynamodb:DeleteItem",
        "dynamodb:DescribeTable",
    ),
    "queue": (
        "sqs:SendMessage",
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes",
        "sqs:SetQueueAttributes",
    ),
    "topic": ("sns:Publish", "sns:Subscribe", "sns:GetTopicAttributes", "sns:SetTopicAttributes"),
    "secret": (
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret",
        "secretsmanager:PutSecretValue",
        "secretsmanager:DeleteSecret",
    ),
    "instance": (
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:TerminateInstances",
        "ec2:ModifyInstanceMetadataOptions",
        "ec2:AssociateIamInstanceProfile",
    ),
    "security-group": (
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:DeleteSecurityGroup",
    ),
    "any": (
        "iam:ListRoles",
        "iam:ListUsers",
        "lambda:CreateFunction",
        "ec2:RunInstances",
        "ssm:SendCommand",
        "s3:ListAllMyBuckets",
        "iam:CreateUser",
        "iam:CreateRole",
        "budgets:ViewBudget",
    ),
}

# A policy action such as "s3:PutObject" is also asked about every resource of these kinds.
SERVICE_KINDS: dict[str, tuple[str, ...]] = {
    "s3": ("bucket", "object"),
    "iam": ("role", "user", "policy", "any"),
    "sts": ("role",),
    "kms": ("key",),
    "lambda": ("function", "any"),
    "dynamodb": ("table",),
    "sqs": ("queue",),
    "sns": ("topic",),
    "secretsmanager": ("secret",),
    "ec2": ("instance", "security-group", "any"),
}


@dataclass(frozen=True)
class Probe:
    id: str
    principal: str  # an IAM user or role ARN; the simulator cannot take a session ARN
    action: str
    resource: str
    resource_policy: dict[str, Any] | None = None
    # True when the resource has a policy that was left out of the probe. The simulator needs a user
    # caller to apply a resource policy, so for a role principal the policy is omitted and the
    # disagreement report knows to expect a difference.
    resource_policy_omitted: bool = False

    @property
    def kind(self) -> str:
        return resource_kind(self.resource)


def resource_kind(arn: str) -> str:
    if arn == "*":
        return "any"
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return "any"
    service, tail = parts[2], parts[5]
    if service == "s3":
        return "object" if "/" in tail else "bucket"
    if service == "iam":
        for prefix, kind in (("role/", "role"), ("user/", "user"), ("policy/", "policy")):
            if tail.startswith(prefix):
                return kind
    if service == "kms" and tail.startswith("key/"):
        return "key"
    if service == "lambda" and tail.startswith("function:"):
        return "function"
    if service == "dynamodb" and tail.startswith("table/"):
        return "table"
    if service in ("sqs", "sns", "secretsmanager"):
        return {"sqs": "queue", "sns": "topic", "secretsmanager": "secret"}[service]
    if service == "ec2" and tail.startswith("instance/"):
        return "instance"
    if service == "ec2" and tail.startswith("security-group/"):
        return "security-group"
    return "any"


# ---------- reading the snapshot ----------


def _principals(services: Mapping[str, Any]) -> list[tuple[str, list[str]]]:
    """(ARN, concrete actions named in its own policies) for every user and role."""
    details = (services.get("iam") or {}).get("authorization_details") or {}
    found = []
    for key, inline_key in (("UserDetailList", "UserPolicyList"), ("RoleDetailList", "RolePolicyList")):
        for item in as_list(details.get(key)):
            actions: set[str] = set()
            for inline in as_list(item.get(inline_key)):
                for st in parse_policy(inline.get("PolicyDocument"), "inline"):
                    actions |= {a for a in (*st.actions, *st.not_actions) if "*" not in a and "?" not in a}
            found.append((item["Arn"], sorted(actions)))
    return found


def _resources(services: Mapping[str, Any]) -> list[tuple[str, str | dict | None]]:
    """(ARN, raw resource policy or None) for everything the snapshot describes."""
    out: list[tuple[str, str | dict | None]] = []
    details = (services.get("iam") or {}).get("authorization_details") or {}
    for bucket in as_list((services.get("s3") or {}).get("buckets")):
        arn = bucket.get("Arn") or f"arn:aws:s3:::{bucket['Name']}"
        out.append((arn, bucket.get("Policy")))
        out.append((f"{arn}/probe-object.txt", bucket.get("Policy")))
    for role in as_list(details.get("RoleDetailList")):
        out.append((role["Arn"], role.get("AssumeRolePolicyDocument")))
    out += [(u["Arn"], None) for u in as_list(details.get("UserDetailList"))]
    out += [(p["Arn"], None) for p in as_list(details.get("Policies")) if "::aws:" not in p["Arn"]]
    out += [(k["Arn"], k.get("Policy")) for k in as_list((services.get("kms") or {}).get("keys"))]
    out += [
        (f["FunctionArn"], f.get("Policy")) for f in as_list((services.get("lambda") or {}).get("functions"))
    ]
    out += [(t["TableArn"], None) for t in as_list((services.get("dynamodb") or {}).get("tables"))]
    out += [
        (q["QueueArn"], q.get("Policy")) for q in as_list((services.get("messaging") or {}).get("queues"))
    ]
    out += [
        (t["TopicArn"], t.get("Policy")) for t in as_list((services.get("messaging") or {}).get("topics"))
    ]
    out += [
        (s["ARN"], s.get("ResourcePolicy"))
        for s in as_list((services.get("secrets_ssm") or {}).get("secrets"))
    ]
    out += [
        (i["arn"], None) for i in as_list((services.get("ec2_vpc") or {}).get("instances")) if i.get("arn")
    ]
    out += [
        (g["arn"], None)
        for g in as_list((services.get("ec2_vpc") or {}).get("security_groups"))
        if g.get("arn")
    ]
    out.append(("*", None))
    return out


def _as_document(raw: str | dict | None) -> dict[str, Any] | None:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return None
    return raw if isinstance(raw, dict) and raw.get("Statement") else None


# ---------- generating ----------


def generate_probes(source: Snapshot | Mapping[str, Any], count: int = 300, seed: int = 7) -> list[Probe]:
    """Up to `count` probes, the same every time for the same snapshot, seed and count.

    Probes are spread across principals. If the snapshot supports fewer than `count` sensible
    questions, the rest are padded with actions asked about resources of other kinds, which still
    exercise wildcard policies. If even that is not enough, fewer are returned.
    """
    services = source.services if isinstance(source, Snapshot) else source
    resources = _resources(services)
    rng = random.Random(seed)  # noqa: S311 - sampling probes, not security

    per_principal: list[list[tuple[str, str, str, dict | None, bool]]] = []
    for principal, own_actions in _principals(services):
        is_role = ":role/" in principal
        sensible: list[tuple[str, str, str, dict | None, bool]] = []
        foreign: list[tuple[str, str, str, dict | None, bool]] = []
        for arn, raw_policy in resources:
            kind = resource_kind(arn)
            policy = _as_document(raw_policy)
            omitted = policy is not None and is_role
            attach = None if omitted else policy
            names = list(ACTIONS.get(kind, ()))
            names += [
                a for a in own_actions if kind in SERVICE_KINDS.get(a.split(":")[0], ()) and a not in names
            ]
            sensible += [(principal, a, arn, attach, omitted) for a in names]
            others = [a for k, acts in ACTIONS.items() if k != kind for a in acts]
            foreign += [(principal, a, arn, attach, omitted) for a in others]
        rng.shuffle(sensible)
        rng.shuffle(foreign)
        per_principal.append(sensible + foreign)

    chosen: list[tuple[str, str, str, dict | None, bool]] = []
    seen: set[tuple[str, str, str]] = set()
    cursor = 0
    while len(chosen) < count and any(
        cursor < len(q) for q in per_principal
    ):  # round-robin across principals
        for queue in per_principal:
            if cursor < len(queue) and len(chosen) < count:
                item = queue[cursor]
                if item[:3] not in seen:
                    seen.add(item[:3])
                    chosen.append(item)
        cursor += 1
    return [
        Probe(f"p{n:04d}", principal, action, resource, policy, omitted)
        for n, (principal, action, resource, policy, omitted) in enumerate(chosen, start=1)
    ]


# ---------- files ----------


def probes_document(probes: Iterable[Probe], context: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {
        "version": FORMAT_VERSION,
        "context": dict(DEFAULT_CONTEXT if context is None else context),
        "probes": [asdict(p) for p in probes],
    }


def read_probes(path: str | Path) -> tuple[list[Probe], dict[str, Any]]:
    """Read a probe file. Returns the probes and the request context they assume."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("version") != FORMAT_VERSION:
        raise ValueError(f"unsupported probe file version: {document.get('version')!r}")
    probes = [Probe(**item) for item in document["probes"]]
    if len({p.id for p in probes}) != len(probes):
        raise ValueError("probe ids are not unique")
    return probes, dict(document.get("context") or {})


def write_probes(path: str | Path, probes: Iterable[Probe], context: Mapping[str, Any] | None = None) -> None:
    Path(path).write_text(json.dumps(probes_document(probes, context), indent=2) + "\n", encoding="utf-8")
