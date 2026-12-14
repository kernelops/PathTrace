"""The baseline patch generator: min-cut edges to operations, with no AI (phase S7, task S7.2).

Every edge the path engine can remove carries `attrs.fix`, the operation that removes it (see
`graph/README.md`).
This turns those edges into real operations by reading the snapshot: which security group and port, which
statement of which policy, which trust statement. It is always available, needs no model, and gives the LLM
agent something to be compared with (M11).

For one path the generator yields **candidate patches, cheapest first**: the path's removable edges ordered by
fix cost and then by distance from the entry, and for each edge one or more ways to remove it. The caller
verifies them in order and keeps the first that passes (`verify.pipeline.remediate`). A cut that the verifier
rejects (it breaks normal use, or the path survives through another route) is not an error, it is the next
candidate.

How each edge becomes operations:

* `sg.revoke_ingress`: one `sg.revoke_ingress` per world CIDR on the rule.
* `ec2.require_imdsv2`: `ec2.require_imdsv2` for the instance.
* `lambda.url.set_auth`: `lambda.url.set_auth` to `AWS_IAM`.
* `apigw.require_authorizer`: `apigw.require_authorizer` with `AWS_IAM`.
* `ebs.unshare_snapshot`: `ebs.unshare_snapshot`.
* `s3.set_public_access_block`: `s3.set_public_access_block`, then `s3.remove_policy_statement` for each
  public statement.
* `iam.role.set_trust`: the trust policy without the principal that the edge lets in.
* `iam.policy.remove_statement`: remove the escalation permission from the statement that grants it.
* `iam.policy.restrict_resource`: narrow to what the replay set shows is used, then remove the read
  permission.

A permission is removed *by name* from its statement (`actions=[...]`) when the statement lists it, so the
rest of the statement stays; a statement that grants it through a wildcard is removed whole.
"""

import fnmatch
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from pathtrace.patch import dsl
from pathtrace.patch.apply_snapshot import (
    PatchError,
    _details,
    _doc,
    _inline_key,
    _list,
    _principal,
    _statements,
)
from pathtrace.schemas import Edge, Graph, Node, Path, Snapshot, Untrusted
from pathtrace.verify.replay import ReplayItem, used_resources

MAX_CANDIDATES = 12
# Permissions are tried in this order: identity-and-access actions are the escalation, the rest are the setup.
_SENSITIVE_PREFIXES = ("iam:", "sts:", "ssm:")


def _tail(ident: str) -> str:
    return ident.rsplit("/", 1)[-1].rsplit(":", 1)[-1] if ident.startswith("arn:") else ident


def _account(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else None


def _matches(patterns: Iterable[str], value: str) -> bool:
    return any(fnmatch.fnmatchcase(value.lower(), p.lower()) for p in patterns)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


class Grant:
    """A statement of an identity policy that allows an action on a resource."""

    def __init__(self, policy: str, index: int, statement: Mapping[str, Any], unique_sid: bool) -> None:
        self.policy, self.index, self.statement = policy, index, statement
        self.sid = str(statement["Sid"]) if statement.get("Sid") and unique_sid else None

    def literal(self, action: str) -> bool:
        """Does the statement list this action by name (so it can be removed alone)?"""
        return action.lower() in {a.lower() for a in _as_list(self.statement.get("Action"))}


class BaselineGenerator:
    def __init__(self, snapshot: Snapshot, graph: Graph, replay: Sequence[ReplayItem] = ()) -> None:
        self.snapshot = snapshot
        self.graph = graph
        self.replay = list(replay)
        self.nodes: dict[str, Node] = {n.id: n for n in graph.nodes}
        self.edges = {e.ref(): e for e in graph.edges}

    # ---------- the order to try ----------

    def removable(self, path: Path) -> list[Edge]:
        """The path's edges that have a fix, cheapest first, nearest the entry on a tie."""
        ordered = []
        for position, path_edge in enumerate(path.edges):
            edge = self.edges.get(path_edge.ref(), path_edge)
            if edge.attrs.get("fix") and edge.attrs.get("fix_cost") is not None:
                ordered.append((int(edge.attrs["fix_cost"]), position, edge))
        return [edge for _, _, edge in sorted(ordered, key=lambda t: (t[0], t[1]))]

    def candidates(self, path: Path) -> Iterator[dsl.TypedPatch]:
        """Patches that might break the path, most promising first. Verify each; none is trusted."""
        made = 0
        for edge in self.removable(path):
            for ops, why in self._for_edge(edge):
                if made >= MAX_CANDIDATES:
                    return
                made += 1
                yield dsl.TypedPatch(
                    patch_id=f"pt-{path.path_id.removeprefix('path-')}-{made:02d}",
                    target_path=path.path_id,
                    ops=ops,  # type: ignore[arg-type]
                    rationale=Untrusted(
                        f"Cuts {edge.type} {edge.src} -> {edge.dst} (cost {edge.attrs['fix_cost']}): {why}"
                    ),
                    generator="baseline",
                )

    def _for_edge(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        handler = {
            "sg.revoke_ingress": self._sg,
            "ec2.require_imdsv2": self._imds,
            "lambda.url.set_auth": self._function_url,
            "apigw.require_authorizer": self._route,
            "ebs.unshare_snapshot": self._unshare,
            "s3.set_public_access_block": self._public_bucket,
            "iam.role.set_trust": self._trust,
            "iam.policy.remove_statement": self._escalation,
            "iam.policy.restrict_resource": self._read_access,
        }.get(str(edge.attrs.get("fix")))
        if handler is not None:
            yield from handler(edge)

    # ---------- network, functions, data ----------

    def _sg(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        group = self.nodes[edge.dst].attrs.get("group_id")
        protocol = str(edge.attrs.get("protocol", "tcp"))
        if protocol not in ("tcp", "udp", "-1"):
            return
        cidrs = [str(c) for c in edge.attrs.get("cidrs") or []]
        if not group or protocol not in ("tcp", "udp", "-1") or not cidrs:
            return
        ports: dict[str, Any] = (
            {}
            if protocol == "-1"
            else {"port": edge.attrs.get("from_port"), "to_port": edge.attrs.get("to_port")}
        )
        ops = [
            dsl.SgRevokeIngress(op="sg.revoke_ingress", sg=group, protocol=protocol, cidr=c, **ports)  # type: ignore[arg-type]
            for c in cidrs
        ]  # type: ignore[arg-type]
        yield ops, f"close the world-open {protocol} rule on {group}"

    def _imds(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        instance = self.nodes[edge.dst].attrs.get("instance_id")
        if instance:
            yield (
                [dsl.Ec2RequireImdsv2(op="ec2.require_imdsv2", instance=instance)],
                f"require IMDSv2 on {instance}",
            )

    def _function_url(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        arn = self.nodes[edge.dst].attrs.get("arn")
        if arn:
            name = _tail(str(arn))
            yield (
                [dsl.LambdaUrlSetAuth(op="lambda.url.set_auth", function=name)],
                f"put {name}'s URL behind IAM",
            )

    def _route(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        api, route = edge.evidence.get("api"), edge.evidence.get("route")
        if isinstance(api, str) and isinstance(route, str):
            op = dsl.ApigwRequireAuthorizer(op="apigw.require_authorizer", api=api, route=route)
            yield [op], f"require authorisation on {route}"

    def _unshare(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        arn = self.nodes[edge.dst].attrs.get("arn")
        if arn:
            resource = _tail(str(arn))
            yield (
                [dsl.EbsUnshareSnapshot(op="ebs.unshare_snapshot", resource=resource)],
                f"stop sharing {resource}",
            )

    def _public_bucket(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        arn = self.nodes[edge.dst].attrs.get("arn")
        if not arn:
            return
        bucket = _tail(str(arn))
        yield (
            [dsl.S3SetPublicAccessBlock(op="s3.set_public_access_block", bucket=bucket)],
            f"block public access on {bucket}",
        )
        record = next(
            (b for b in _list(self.snapshot.services.get("s3") or {}, "buckets") if b.get("Name") == bucket),
            None,
        )
        if record is None or not record.get("Policy"):
            return
        statements = _statements(_doc(record["Policy"], "baseline"))
        public = [
            i
            for i, s in enumerate(statements)
            if isinstance(s, Mapping)
            and s.get("Effect") == "Allow"
            and _public_principal(s)
            and not s.get("Condition")
        ]
        if public:
            ops = [
                dsl.S3RemovePolicyStatement(op="s3.remove_policy_statement", bucket=bucket, index=i)
                for i in public[:5]
            ]
            yield ops[::-1], f"remove the public statement(s) from {bucket}'s policy"

    # ---------- identities ----------

    def _trust(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        role = self.nodes[edge.dst]
        arn = str(role.attrs.get("arn") or "")
        if not arn:
            return
        try:
            _, record = _principal(_details(self.snapshot.services, "baseline"), arn, "baseline")
        except Exception:
            return
        doc = _doc(record.get("AssumeRolePolicyDocument"), "baseline")
        new = _trust_without(doc, edge.src, self.nodes[edge.src], _account(arn))
        if new is not None:
            op = dsl.IamRoleSetTrust(op="iam.role.set_trust", role=arn, trust_policy=new)
            yield [op], f"stop {edge.src} assuming {record.get('RoleName')}"

    def _grants(self, principal_arn: str, action: str, resource: str) -> list[Grant]:
        """Allow statements in the principal's own and attached customer-managed policies that cover this."""
        details = _details(self.snapshot.services, "baseline")
        kind, record = _principal(details, principal_arn, "baseline")
        owners = [(kind, record)]
        if kind == "user":
            groups = set(_list(record, "GroupList"))
            owners += [
                ("group", g) for g in _list(details, "GroupDetailList") if g.get("GroupName") in groups
            ]
        customer = {p.get("Arn"): p for p in _list(details, "Policies")}
        documents: list[tuple[str, Any]] = []
        for owner_kind, owner in owners:
            documents += [
                (e["PolicyName"], e.get("PolicyDocument")) for e in _list(owner, _inline_key(owner_kind))
            ]
            for attached in _list(owner, "AttachedManagedPolicies"):
                managed = customer.get(attached.get("PolicyArn")) or {}
                for version in _list(managed, "PolicyVersionList"):
                    if version.get("IsDefaultVersion"):
                        documents.append((str(managed.get("PolicyName")), version.get("Document")))
        grants: list[Grant] = []
        for name, raw in documents:
            if not isinstance(raw, (dict, str)):
                continue
            try:
                statements = _statements(_doc(raw, "baseline"))
            except PatchError:
                statements = []
            sids = [s.get("Sid") for s in statements if isinstance(s, Mapping) and s.get("Sid")]
            for index, statement in enumerate(statements):
                if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow":
                    continue
                if "NotAction" in statement or "NotResource" in statement:
                    continue
                if _matches(_as_list(statement.get("Action")), action) and _matches(
                    _as_list(statement.get("Resource")), resource
                ):
                    unique = bool(statement.get("Sid")) and sids.count(statement["Sid"]) == 1
                    grants.append(Grant(name, index, statement, unique))
        return grants

    def _narrowed(self, principal: str, grant: Grant) -> list[str]:
        """Resources the statement's actions are seen used on, or [] when any action has no evidence.

        Narrowing keeps what people do and drops the rest, so it needs evidence for every action the statement
        grants. A wildcard action cannot be matched to history, so it gives nothing.
        """
        actions = _as_list(grant.statement.get("Action"))
        if not actions or any("*" in a or "?" in a for a in actions):
            return []
        used: dict[str, None] = {}
        for action in actions:
            found = used_resources(self.replay, principal, action)
            if not found:
                return []
            used.update(dict.fromkeys(found))
        return list(used)[: dsl.MAX_RESOURCES]

    def _statement_ref(self, grant: Grant) -> dict[str, Any]:
        return {"sid": grant.sid} if grant.sid else {"index": grant.index}

    def _escalation(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        principal = str(self.nodes[edge.src].attrs.get("arn") or "")
        permissions = [
            p for p in edge.evidence.get("permissions") or [] if isinstance(p, Mapping) and "action" in p
        ]
        permissions.sort(key=lambda p: not str(p["action"]).lower().startswith(_SENSITIVE_PREFIXES))
        seen: set[tuple[str, int, str | None]] = set()
        for permission in permissions:
            action, resource = str(permission["action"]), str(permission.get("resource") or "*")
            for grant in self._grants(principal, action, resource):
                named = action if grant.literal(action) else None
                key = (grant.policy, grant.index, named)
                if key in seen:
                    continue
                seen.add(key)
                narrowed = self._narrowed(principal, grant)
                if narrowed:
                    yield (
                        [
                            dsl.IamPolicyRestrictResource(
                                op="iam.policy.restrict_resource",
                                principal=principal,
                                policy=grant.policy,
                                new_resources=narrowed,
                                **self._statement_ref(grant),
                            )
                        ],
                        f"limit {grant.policy!r} of {_tail(principal)} to what it is seen using",
                    )
                op = dsl.IamPolicyRemoveStatement(
                    op="iam.policy.remove_statement",
                    principal=principal,
                    policy=grant.policy,
                    actions=[named] if named else None,
                    **self._statement_ref(grant),
                )
                what = f"{named} from" if named else "the statement granting it in"
                yield [op], f"remove {what} {grant.policy!r} of {_tail(principal)}"

    def _read_access(self, edge: Edge) -> Iterator[tuple[list[Any], str]]:
        source, target = self.nodes[edge.src], self.nodes[edge.dst]
        principal, arn = str(source.attrs.get("arn") or ""), str(target.attrs.get("arn") or "")
        if not principal or not arn:
            return
        resource = f"{arn}/*" if target.attrs.get("kind") == "bucket" else arn
        for action in [str(a) for a in edge.attrs.get("actions") or []]:
            for grant in self._grants(principal, action, resource):
                used = used_resources(self.replay, principal, action)
                if used:
                    yield (
                        [
                            dsl.IamPolicyRestrictResource(
                                op="iam.policy.restrict_resource",
                                principal=principal,
                                policy=grant.policy,
                                new_resources=used[: dsl.MAX_RESOURCES],
                                **self._statement_ref(grant),
                            )
                        ],
                        f"limit {_tail(principal)}'s {action} to what it is seen using",
                    )
                named = action if grant.literal(action) else None
                yield (
                    [
                        dsl.IamPolicyRemoveStatement(
                            op="iam.policy.remove_statement",
                            principal=principal,
                            policy=grant.policy,
                            actions=[named] if named else None,
                            **self._statement_ref(grant),
                        )
                    ],
                    f"remove {named or 'the read statement'} from {grant.policy!r} of {_tail(principal)}",
                )


def _public_principal(statement: Mapping[str, Any]) -> bool:
    principal = statement.get("Principal")
    if principal == "*":
        return True
    return isinstance(principal, Mapping) and "*" in _as_list(principal.get("AWS"))


def _trust_without(
    doc: Mapping[str, Any], src: str, src_node: Node, own: str | None
) -> dict[str, Any] | None:
    """The trust policy without the entries that let `src` in, or None when that cannot be done precisely."""
    external = src == "external-principal"
    target = str(src_node.attrs.get("arn") or "")
    kept: list[Any] = []
    dropped = False
    for statement in _statements(dict(doc)):
        principal = statement.get("Principal") if isinstance(statement, Mapping) else None
        if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow" or principal is None:
            kept.append(statement)
            continue
        others = {} if principal == "*" else {k: v for k, v in principal.items() if k != "AWS"}
        entries = ["*"] if principal == "*" else _as_list(principal.get("AWS"))
        remaining = []
        for entry in entries:
            account = entry if entry.isdigit() else _account(entry)
            gone = (entry == "*" or bool(account and account != own)) if external else entry == target
            if not external and entry in ("*", f"arn:aws:iam::{own}:root", own):
                return None  # the account is let in as a whole; one principal cannot be taken out of that
            dropped = dropped or gone
            if not gone:
                remaining.append(entry)
        if remaining or others:
            kept.append({**statement, "Principal": {**others, **({"AWS": remaining} if remaining else {})}})
    if not dropped:
        return None
    if not any(isinstance(s, Mapping) and s.get("Effect") == "Allow" for s in kept):
        kept.append(
            {
                "Sid": "PathTraceOwnAccount",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{own}:root"},
                "Action": "sts:AssumeRole",
            }
        )
    return {**{k: v for k, v in doc.items() if k != "Statement"}, "Statement": kept}
