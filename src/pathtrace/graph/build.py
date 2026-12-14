"""Snapshot to attack graph (build.md Phase 4, step 4).

Nodes are identities, network, compute and data. Edges say what an attacker can do next. Every node and edge
keeps the JSON it was built from (`evidence`), so a reviewer can check it.

**Entry nodes** (where an attacker starts): `internet`, `external-principal` (anyone with their own AWS
account), and identities whose credentials are assumed leaked (`assumed_breach`, from
`labs/assumed_breach.yaml`).

**Target nodes** are data that is classified (see `sensitivity.py`). `can-access` and `exposes` edges
into them mean the attacker can *read* the data. An identity that can write but not read it is not a path
(decoy D5), and
an object encrypted with a customer KMS key also needs `kms:Decrypt` (decoy D4).

**Footholds.** An internet-reachable security group becomes an edge to an instance only when the attacker gets
something from it: a shell (`shell`, an open SSH or RDP port) or the instance's credentials through a web
request (`imds-ssrf`, which needs IMDSv1). An open web port on an instance that requires IMDSv2 is not a path.

Edge keys tell parallel edges apart (`tcp/22`, `shell`, `E3`). An edge may carry:

* `fix_cost`: what it costs to remove the edge (plan section 9.4); no `fix_cost` means it cannot be cut;
* `fix`: the patch operation that removes it, for the baseline generator (S7);
* `via`: the keys of the incoming edges that enable it (a foothold needs its own port);
* `auth`: a factor below 1 when the step needs a credential (SSH is 0.7).
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pathtrace.graph import network
from pathtrace.graph.escalation import ADMIN_PREFIX, derive_escalations
from pathtrace.graph.judge import ANONYMOUS_CONTEXT, EXTERNAL_ARN, NO, Answer, Judge, best, combine
from pathtrace.graph.labels import planted_label
from pathtrace.graph.sensitivity import classify
from pathtrace.graph.world import Function, Instance, Principal, World, safe_name
from pathtrace.posture.helpers import as_list
from pathtrace.schemas import Edge, EdgeType, Graph, Node, Snapshot

READ_ACTIONS = {
    "bucket": ("s3:GetObject",),
    "table": ("dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:BatchGetItem"),
    "secret": ("secretsmanager:GetSecretValue",),
}
WRITE_ACTIONS = {
    "bucket": ("s3:PutObject", "s3:DeleteObject"),
    "table": ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"),
    "secret": ("secretsmanager:PutSecretValue", "secretsmanager:UpdateSecret"),
}
NODE_PREFIX = {"bucket": "s3", "table": "ddb", "secret": "secret", "snapshot": "snapshot", "image": "ami"}
# Snapshots, images and secrets are sensitive by nature unless a tag says otherwise.
DEFAULT_CLASS = {"secret": "internal", "snapshot": "internal", "image": "internal"}
_LAMBDA_IN_URI = re.compile(r"(arn:aws:lambda:[^:/]+:\d+:function:[A-Za-z0-9_-]+)")
_ALLOWED_RULE_PROTOCOLS = ("tcp", "udp", "-1")


@dataclass
class DataNode:
    node: str
    kind: str  # bucket, table, secret, snapshot, image
    arn: str
    name: str
    sensitivity: str
    record: Mapping[str, Any]
    kms_key: str | None = None


@dataclass
class Access:
    answer: Answer
    actions: list[str]
    scope: str  # "bucket" (the whole bucket or table) or "prefix"
    privilege: str  # read, write or admin
    kms: dict[str, Any] | None = None


class GraphBuilder:
    def __init__(self, snapshot: Snapshot, judge: Judge, assumed_breach: Iterable[str] = ()) -> None:
        self.snapshot = snapshot
        self.services: Mapping[str, Any] = snapshot.services
        self.judge = judge
        self.assumed_breach = tuple(assumed_breach)
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple[str, str, str, str | None], Edge] = {}
        self.warnings: list[str] = []
        self.data: list[DataNode] = []
        self.world: World

    # ---------- small helpers ----------

    def add_node(
        self,
        node_id: str,
        node_type: str,
        attrs: dict[str, Any],
        evidence: Mapping[str, Any],
        tags: Any = None,
    ) -> Node:
        if node_id in self.nodes:
            self.nodes[node_id].attrs.update(attrs)
            return self.nodes[node_id]
        node = Node(
            id=node_id, type=node_type, attrs=attrs, evidence=dict(evidence), planted=planted_label(tags)
        )
        self.nodes[node_id] = node
        return node

    def add_edge(
        self,
        src: str,
        dst: str,
        edge_type: EdgeType,
        key: str | None = None,
        *,
        attrs: dict[str, Any] | None = None,
        evidence: Mapping[str, Any] | None = None,
        conditional: bool = False,
    ) -> None:
        ident = (src, dst, edge_type, key)
        if ident in self.edges and (conditional or not self.edges[ident].conditional):
            return  # keep the stronger (definite) edge
        planted = self.nodes[src].planted or self.nodes[dst].planted
        self.edges[ident] = Edge(
            src=src,
            dst=dst,
            type=edge_type,
            key=key,
            attrs=attrs or {},
            evidence=dict(evidence or {}),
            conditional=conditional,
            planted=planted,
        )

    def _service(self, name: str) -> Mapping[str, Any]:
        data = self.services.get(name)
        return {} if data is None or "not_collected" in data else data

    # ---------- build ----------

    def build(self) -> Graph:
        self._entries()
        self._identities()
        self._compute()
        self._data()
        self._network()
        self._public_data()
        self._assume()
        self._access()
        self._escalate()
        self._mark_entries()
        nodes = sorted(self.nodes.values(), key=lambda n: n.id)
        edges = sorted(self.edges.values(), key=lambda e: (e.src, e.dst, e.type, e.key or ""))
        return Graph(nodes=nodes, edges=edges)

    # ---------- entries ----------

    def _entries(self) -> None:
        self.add_node("internet", "internet", {"entry": "internet"}, {"note": "anyone on the internet"})
        self.add_node(
            "external-principal",
            "external-principal",
            {"entry": "external"},
            {"note": "anyone with an AWS account"},
        )

    def _mark_entries(self) -> None:
        by_name: dict[str, Principal] = {}
        for p in self.world.principals:
            for alias in (p.arn, p.node, p.name):
                by_name.setdefault(alias, p)
        for name in self.assumed_breach:
            principal = by_name.get(name)
            if principal is None:
                self.warnings.append(f"assumed-breach identity '{name}' is not in the snapshot")
                continue
            self.nodes[principal.node].attrs["entry"] = "assumed-breach"

    # ---------- identities, compute ----------

    def _identities(self) -> None:
        iam = self._service("iam")
        details = iam.get("authorization_details") or {}
        principals: list[Principal] = []
        for user in sorted(as_list(details.get("UserDetailList")), key=lambda u: u["Arn"]):
            principals.append(
                Principal(user["Arn"], f"user:{user['UserName']}", "user", user["UserName"], user)
            )
        for role in sorted(as_list(details.get("RoleDetailList")), key=lambda r: r["Arn"]):
            principals.append(
                Principal(role["Arn"], f"role:{role['RoleName']}", "role", role["RoleName"], role)
            )
        account = next((a for a in (_account(p.arn) for p in principals) if a), "000000000000")
        policies = {
            p["Arn"]: p
            for p in as_list(details.get("Policies"))
            if "::aws:" not in p["Arn"]  # customer-managed only: AWS-managed policies cannot be edited
        }
        self.world = World(self.judge, account, self.snapshot.region, principals, policies=policies)
        for p in principals:
            self.add_node(
                p.node,
                p.kind,
                {"arn": p.arn, "path": p.record.get("Path")},
                p.record,
                tags=p.record.get("Tags"),
            )

    def _compute(self) -> None:
        details = (self._service("iam").get("authorization_details")) or {}
        profile_role = {
            prof["Arn"]: role["Arn"]
            for role in as_list(details.get("RoleDetailList"))
            for prof in as_list(role.get("InstanceProfileList"))
        }
        used: set[str] = set()
        for record in sorted(
            as_list(self._service("ec2_vpc").get("instances")), key=lambda i: i["InstanceId"]
        ):
            if (record.get("State") or {}).get("Name") == "terminated":
                continue
            iid = record["InstanceId"]
            label = safe_name(_name_tag(record), iid)
            node = f"ec2:{label}" if f"ec2:{label}" not in used else f"ec2:{iid}"
            used.add(node)
            arn = (
                record.get("arn") or f"arn:aws:ec2:{self.snapshot.region}:{self.world.account}:instance/{iid}"
            )
            role_arn = profile_role.get((record.get("IamInstanceProfile") or {}).get("Arn", ""))
            self.world.instances.append(Instance(iid, arn, node, role_arn, record))
            self.add_node(
                node,
                "instance",
                {
                    "instance_id": iid,
                    "public_ip": record.get("PublicIpAddress"),
                    "imds_v1": network.imds_v1_enabled(record),
                },
                record,
                tags=record.get("Tags"),
            )
            role = next((p for p in self.world.roles if p.arn == role_arn), None)
            if role is not None:
                self.add_edge(
                    node,
                    role.node,
                    "uses",
                    attrs={"via_profile": record["IamInstanceProfile"]["Arn"]},
                    evidence={"instance": iid},
                )
        for record in sorted(
            as_list(self._service("lambda").get("functions")), key=lambda f: f["FunctionArn"]
        ):
            name = record["FunctionName"]
            node = f"lambda:{safe_name(name, name[:40])}"
            role_arn = record.get("Role")
            self.world.functions.append(Function(name, record["FunctionArn"], node, role_arn, record))
            self.add_node(
                node,
                "function",
                {"arn": record["FunctionArn"]},
                {k: v for k, v in record.items() if k != "Environment"},
                tags=record.get("Tags"),
            )
            role = next((p for p in self.world.roles if p.arn == role_arn), None)
            if role is not None:
                self.add_edge(
                    node, role.node, "uses", attrs={"as": "execution role"}, evidence={"function": name}
                )
        self.world.index()

    # ---------- data ----------

    def _data(self) -> None:
        kms_keys = as_list(self._service("kms").get("keys"))

        def key_arn(ref: str | None) -> str | None:
            if not ref:
                return None
            if ref.startswith("arn:"):
                return ref
            for key in kms_keys:
                aliases = [a.get("AliasName") for a in as_list(key.get("Aliases"))]
                if ref in (key.get("KeyId"), key.get("Arn"), *aliases):
                    return key["Arn"]
            return f"arn:aws:kms:{self.snapshot.region}:{self.world.account}:key/{ref.removeprefix('alias/')}"

        for bucket in sorted(as_list(self._service("s3").get("buckets")), key=lambda b: b["Name"]):
            name = bucket["Name"]
            arn = bucket.get("Arn") or f"arn:aws:s3:::{name}"
            default = ((bucket.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [{}])[0]
            rule = default.get("ApplyServerSideEncryptionByDefault") or {}
            kms = (
                key_arn(rule.get("KMSMasterKeyID"))
                if str(rule.get("SSEAlgorithm", "")).startswith("aws:kms")
                else None
            )
            self._data_node("bucket", name, arn, bucket, bucket.get("TagSet"), kms)
        for table in sorted(as_list(self._service("dynamodb").get("tables")), key=lambda t: t["TableName"]):
            self._data_node("table", table["TableName"], table["TableArn"], table, table.get("Tags"))
        for secret in sorted(
            as_list(self._service("secrets_ssm").get("secrets")), key=lambda s: s.get("ARN", "")
        ):
            if secret.get("ARN"):
                self._data_node(
                    "secret",
                    secret.get("Name") or secret["ARN"].split(":")[-1],
                    secret["ARN"],
                    secret,
                    secret.get("Tags"),
                    key_arn(secret.get("KmsKeyId")),
                )
        ebs = self._service("ebs")
        for snap in sorted(as_list(ebs.get("snapshots")), key=lambda s: s["SnapshotId"]):
            arn = snap.get("arn") or f"arn:aws:ec2:{self.snapshot.region}::snapshot/{snap['SnapshotId']}"
            self._data_node("snapshot", snap["SnapshotId"], arn, snap, snap.get("Tags"))
        for image in sorted(as_list(ebs.get("images")), key=lambda i: i["ImageId"]):
            arn = image.get("arn") or f"arn:aws:ec2:{self.snapshot.region}::image/{image['ImageId']}"
            self._data_node("image", image["ImageId"], arn, image, image.get("Tags"))

    def _data_node(
        self, kind: str, name: str, arn: str, record: Mapping[str, Any], tags: Any, kms: str | None = None
    ) -> None:
        sensitivity = classify(
            {"Tags": tags, "Sample": record.get("Sample")}, default=DEFAULT_CLASS.get(kind)
        )
        node = f"{NODE_PREFIX[kind]}:{safe_name(name, name[:40])}"
        attrs: dict[str, Any] = {"kind": kind, "arn": arn, "sensitivity": sensitivity}
        if sensitivity:
            attrs["target"] = True
        if kms:
            attrs["kms_key"] = kms
        evidence = {k: v for k, v in record.items() if k != "Sample"}
        self.add_node(node, kind, attrs, evidence, tags=tags)
        if sensitivity:
            self.data.append(DataNode(node, kind, arn, name, sensitivity, record, kms))

    # ---------- network ----------

    def _network(self) -> None:
        services = self.services
        if not self._service("ec2_vpc"):
            self.warnings.append("no ec2_vpc data in the snapshot: internet reachability is not modelled")
        exposures = network.unique(network.internet_exposures(services)) if self._service("ec2_vpc") else []
        groups = {g["GroupId"]: g for g in as_list(self._service("ec2_vpc").get("security_groups"))}
        instances = {i.instance_id: i for i in self.world.instances}

        used: set[str] = set()
        group_node: dict[str, str] = {}
        for gid in sorted({e.group_id for e in exposures}):
            label = safe_name(groups[gid].get("GroupName"), gid)
            node = f"sg:{label}" if f"sg:{label}" not in used else f"sg:{gid}"
            used.add(node)
            group_node[gid] = node
            self.add_node(
                node, "security-group", {"group_id": gid}, groups[gid], tags=groups[gid].get("Tags")
            )

        by_rule: dict[tuple[str, str], list[network.Exposure]] = {}
        for exp in exposures:
            by_rule.setdefault((exp.group_id, exp.key), []).append(exp)
        for (gid, key), items in sorted(by_rule.items()):
            first = items[0]
            admin = sorted({p for e in items for p in e.admin_ports})
            cidrs = sorted({network.WORLD_V4 if e.family == "v4" else network.WORLD_V6 for e in items})
            self.add_edge(
                "internet",
                group_node[gid],
                "reaches",
                key,
                attrs={
                    "protocol": first.protocol,
                    "from_port": first.from_port,
                    "to_port": first.to_port,
                    "ports": sorted({p for e in items for p in e.ports}),
                    "cidrs": cidrs,
                    "instances": sorted({e.instance_id for e in items}),
                    "fix_cost": 1
                    if admin
                    else 2,  # closing an admin port is free; closing a service port costs the service
                    "fix": "sg.revoke_ingress",
                },
                evidence={
                    "permission": dict(first.evidence.get("permission", {})),
                    "route_table": first.evidence.get("route_table"),
                    "network_acl": first.evidence.get("network_acl"),
                },
            )

        foothold: dict[tuple[str, str, str], dict[str, Any]] = {}
        for exp in exposures:
            instance = instances.get(exp.instance_id)
            if instance is None:
                continue
            if exp.admin_ports:
                slot = foothold.setdefault(
                    (exp.group_id, exp.instance_id, "shell"), {"via": set(), "ports": set()}
                )
                slot["via"].add(exp.key)
                slot["ports"].update(exp.admin_ports)
            web_ports = [p for p in exp.ports if p not in network.ADMIN_PORTS]
            if web_ports and network.imds_v1_enabled(instance.record):
                slot = foothold.setdefault(
                    (exp.group_id, exp.instance_id, "imds-ssrf"), {"via": set(), "ports": set()}
                )
                slot["via"].add(exp.key)
                slot["ports"].update(web_ports)
        for (gid, iid, kind), slot in sorted(foothold.items()):
            instance = instances[iid]
            attrs: dict[str, Any] = {
                "access": kind,
                "via": sorted(slot["via"]),
                "ports": sorted(slot["ports"]),
            }
            if kind == "shell":
                attrs["auth"] = 0.7  # SSH and RDP need a credential
            else:
                tokens = (instance.record.get("MetadataOptions") or {}).get("HttpTokens")
                attrs.update({"auth": 1.0, "fix_cost": 1, "fix": "ec2.require_imdsv2", "http_tokens": tokens})
            self.add_edge(
                group_node[gid],
                instance.node,
                "attached-to",
                kind,
                attrs=attrs,
                evidence={"instance": iid, "group": gid},
            )

        self._lambda_exposure()

    def _lambda_exposure(self) -> None:
        by_arn = {f.arn: f for f in self.world.functions}
        for fn in self.world.functions:
            urls = [u for u in as_list(fn.record.get("UrlConfigs")) if u.get("AuthType") == "NONE"]
            if urls:
                self.add_edge(
                    "internet",
                    fn.node,
                    "exposes",
                    "url",
                    attrs={"auth_type": "NONE", "fix_cost": 1, "fix": "lambda.url.set_auth"},
                    evidence={"urls": [u.get("FunctionUrl") for u in urls]},
                )
        apigw = self._service("apigw")
        for api in as_list(apigw.get("apis")):
            integrations = {i["IntegrationId"]: i for i in as_list(api.get("Integrations"))}
            for route in as_list(api.get("Routes")):
                if (
                    route["RouteKey"].upper().startswith("OPTIONS ")
                    or route.get("AuthorizationType", "NONE") != "NONE"
                ):
                    continue
                target = integrations.get(str(route.get("Target", "")).removeprefix("integrations/"), {})
                self._api_route(
                    api.get("Name") or api["ApiId"],
                    route["RouteKey"],
                    target.get("IntegrationUri"),
                    by_arn,
                    api,
                )
        for api in as_list(apigw.get("rest_apis")):
            for resource in as_list(api.get("resources")):
                for verb, method in (resource.get("resourceMethods") or {}).items():
                    if verb.upper() == "OPTIONS" or method.get("authorizationType", "NONE") != "NONE":
                        continue
                    uri = (method.get("methodIntegration") or {}).get("uri")
                    self._api_route(
                        api.get("name") or api["id"], f"{verb} {resource['path']}", uri, by_arn, api
                    )

    def _api_route(
        self,
        api_name: str,
        route_key: str,
        uri: str | None,
        functions: Mapping[str, Function],
        api: Mapping[str, Any],
    ) -> None:
        node = f"api:{safe_name(api_name, 'api')}:{re.sub(r'[^A-Za-z0-9._/-]+', '_', route_key)[:40]}"
        self.add_node(
            node, "api-route", {"route": route_key}, {"api": api_name, "route": route_key}, tags=None
        )
        self.add_edge(
            "internet",
            node,
            "exposes",
            "route",
            attrs={"authorizer": None, "fix_cost": 1, "fix": "apigw.require_authorizer"},
            evidence={"api": api_name, "route": route_key},
        )
        match = _LAMBDA_IN_URI.search(uri or "")
        target = functions.get(match.group(1)) if match else None
        if target is not None:
            self.add_edge(
                node, target.node, "reaches", attrs={"integration": "lambda"}, evidence={"uri": uri}
            )

    # ---------- what the internet can read directly ----------

    def _public_data(self) -> None:
        for data in self.data:
            if data.kind == "bucket":
                access = self._read("*", data, ANONYMOUS_CONTEXT)
                if access.answer.possible:
                    self.add_edge(
                        "internet",
                        data.node,
                        "exposes",
                        "public-read",
                        attrs=self._access_attrs(access, 1, "s3.set_public_access_block"),
                        evidence={
                            "reasons": list(access.answer.reasons),
                            "decision": access.answer.decision.value,
                        },
                        conditional=access.answer.maybe,
                    )
        ebs = self._service("ebs")
        for snap in as_list(ebs.get("snapshots")):
            if any(
                isinstance(p, Mapping) and p.get("Group") == "all"
                for p in as_list(snap.get("CreateVolumePermissions"))
            ):
                self._public_share("snapshot", snap["SnapshotId"], "ebs.unshare_snapshot")
        for image in as_list(ebs.get("images")):
            if image.get("Public") is True or any(
                isinstance(p, Mapping) and p.get("Group") == "all"
                for p in as_list(image.get("LaunchPermissions"))
            ):
                self._public_share("image", image["ImageId"], "ebs.unshare_snapshot")

    def _public_share(self, kind: str, name: str, fix: str) -> None:
        node = f"{NODE_PREFIX[kind]}:{safe_name(name, name[:40])}"
        if node in self.nodes and self.nodes[node].attrs.get("target"):
            self.add_edge(
                "internet",
                node,
                "exposes",
                "public-share",
                attrs={"privilege": "read", "fix_cost": 1, "fix": fix},
                evidence={"shared_with": "everyone"},
            )

    # ---------- who can assume what ----------

    def _assume(self) -> None:
        world = self.world
        for role in world.roles:
            candidates = self._trust_candidates(role)
            for who in candidates:
                if who.arn == role.arn:
                    continue
                answer = world.judge.ask(who.arn, "sts:AssumeRole", role.arn)
                if answer.possible:
                    world.assume.setdefault(who.arn, set()).add(role.arn)
                    self.add_edge(
                        who.node,
                        role.node,
                        "can-assume",
                        attrs={"fix_cost": 3, "fix": "iam.role.set_trust"},
                        evidence={"reasons": list(answer.reasons), "decision": answer.decision.value},
                        conditional=answer.maybe,
                    )
            if self._open_to_outsiders(role):
                answer = world.judge.ask(EXTERNAL_ARN, "sts:AssumeRole", role.arn)
                if answer.possible:
                    self.add_edge(
                        "external-principal",
                        role.node,
                        "can-assume",
                        # A trust open to anyone is a mistake, so fixing it is cheap. Removing a trust that
                        # names a specific principal (cost 3) is a design change.
                        attrs={"fix_cost": 1, "fix": "iam.role.set_trust"},
                        evidence={"reasons": list(answer.reasons), "decision": answer.decision.value},
                        conditional=answer.maybe,
                    )

    def _trust_statements(self, role: Principal) -> list[Any]:
        model = self.judge.model
        if model is not None:
            return list(model.resource(role.arn, "sts:AssumeRole").statements)
        return []

    def _open_to_outsiders(self, role: Principal) -> bool:
        model = self.judge.model
        if model is None:
            return True  # a plain Evaluator decides
        return any(
            st.effect == "Allow"
            and st.principal is not None
            and (st.principal.wildcard or _names_other_account(st.principal.aws, self.world.account))
            for st in self._trust_statements(role)
        )

    def _trust_candidates(self, role: Principal) -> list[Principal]:
        """Principals the role's trust policy could let in. The evaluator then says whether it does."""
        if self.judge.model is None:
            return list(self.world.principals)
        wanted: dict[str, Principal] = {}
        for st in self._trust_statements(role):
            if st.effect != "Allow" or st.principal is None:
                continue
            account_wide = st.principal.wildcard
            for entry in st.principal.aws:
                if entry in (self.world.account, f"arn:aws:iam::{self.world.account}:root"):
                    account_wide = True
                elif entry in self.world.by_arn:
                    wanted[entry] = self.world.by_arn[entry]
            if account_wide:
                return [p for p in self.world.principals if p.arn != role.arn]
        return list(wanted.values())

    # ---------- who can read what ----------

    def _read(
        self,
        principal: str,
        data: DataNode,
        ctx: Mapping[str, Any] | None = None,
        *,
        grant_identity: bool = False,
    ) -> Access:
        judge = self.judge
        actions = READ_ACTIONS.get(data.kind)
        if not actions:
            return Access(NO, [], "bucket", "read")
        generic = f"{data.arn}/*" if data.kind == "bucket" else data.arn
        probes = [(generic, "bucket")] + [
            (r, "prefix") for r in self._prefix_probes(principal, data, generic)
        ]
        found: list[tuple[str, Answer, str]] = []
        for resource, scope in probes:
            for action in actions:
                answer = judge.ask(principal, action, resource, ctx, grant_identity=grant_identity)
                if answer.possible:
                    found.append((action, answer, scope))
        if not found:
            return Access(NO, [], "bucket", "read")
        read = best(*(a for _, a, _ in found))
        scope = "bucket" if any(s == "bucket" for _, _, s in found) else "prefix"
        kms = None
        if data.kms_key:
            decrypt = judge.ask(principal, "kms:Decrypt", data.kms_key, ctx, grant_identity=grant_identity)
            kms = {"key": data.kms_key, "decision": decrypt.decision.value}
            read = combine(read, decrypt)
            if not read.possible:
                return Access(read, [], scope, "read", kms)
        privilege = "read"
        writes = WRITE_ACTIONS.get(data.kind, ())
        if any(judge.ask(principal, a, generic, ctx, grant_identity=grant_identity).yes for a in writes):
            privilege = "write"
        if grant_identity or judge.is_full_admin(principal):
            privilege = "admin"
        return Access(read, sorted({a for a, _, _ in found}), scope, privilege, kms)

    def _prefix_probes(self, principal: str, data: DataNode, generic: str) -> list[str]:
        """Object keys under the prefixes a principal's policies name, so a prefix-scoped read counts."""
        model = self.judge.model
        if model is None or data.kind != "bucket":
            return []
        caller = model.caller(principal)
        statements = list(caller.identity) if caller else []
        statements += list(model.resource(data.arn, "s3:GetObject").statements)
        patterns = {
            r for st in statements for r in st.resources if r.startswith(data.arn + "/") and r != generic
        }
        return [p.replace("*", "x").replace("?", "x") for p in sorted(patterns)][:5]

    @staticmethod
    def _access_attrs(access: Access, fix_cost: int, fix: str) -> dict[str, Any]:
        attrs: dict[str, Any] = {
            "actions": access.actions,
            "privilege": access.privilege,
            "scope": access.scope,
            "fix_cost": fix_cost,
            "fix": fix,
        }
        if access.kms:
            attrs["kms"] = access.kms
        return attrs

    def _readable_targets(self) -> list[DataNode]:
        """Data worth an edge from an identity. Reading data that is public by classification is no breach, so
        public data is a target only through exposure from the internet (`_public_data`)."""
        return [d for d in self.data if d.sensitivity != "public"]

    def _access(self) -> None:
        for principal in self.world.principals:
            for data in self._readable_targets():
                access = self._read(principal.arn, data)
                if access.answer.possible:
                    self.add_edge(
                        principal.node,
                        data.node,
                        "can-access",
                        attrs=self._access_attrs(access, 2, "iam.policy.restrict_resource"),
                        evidence={
                            "reasons": list(access.answer.reasons),
                            "decision": access.answer.decision.value,
                        },
                        conditional=access.answer.maybe,
                    )

    # ---------- escalation ----------

    def _escalate(self) -> None:
        for derived in derive_escalations(self.world):
            if derived.admin_of is not None and derived.dst not in self.nodes:
                owner = derived.admin_of
                self.add_node(
                    derived.dst,
                    "escalated-identity",
                    {"principal": owner.arn},
                    {"note": f"{owner.node} after it rewrites or attaches an administrator policy"},
                    tags=owner.record.get("Tags"),
                )
                for data in self._readable_targets():
                    access = self._read(owner.arn, data, grant_identity=True)
                    if access.answer.possible:
                        self.add_edge(
                            derived.dst,
                            data.node,
                            "can-access",
                            attrs=self._access_attrs(access, 2, "iam.boundary.set"),
                            evidence={
                                "reasons": list(access.answer.reasons),
                                "decision": access.answer.decision.value,
                            },
                            conditional=access.answer.maybe,
                        )
            self.add_edge(
                derived.src,
                derived.dst,
                "can-become",
                derived.technique,
                attrs={"technique": derived.technique, "fix_cost": 2, "fix": "iam.policy.remove_statement"},
                evidence=derived.evidence,
                conditional=derived.answer.maybe,
            )


def _account(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else None


def _name_tag(record: Mapping[str, Any]) -> str | None:
    for tag in as_list(record.get("Tags")):
        if isinstance(tag, Mapping) and tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def _names_other_account(principals: Iterable[str], own: str) -> bool:
    for entry in principals:
        account = entry if entry.isdigit() else _account(entry)
        if account and account != own:
            return True
    return False


def build_graph(
    snapshot: Snapshot, judge: Judge, assumed_breach: Iterable[str] = ()
) -> tuple[Graph, list[str]]:
    builder = GraphBuilder(snapshot, judge, assumed_breach)
    graph = builder.build()
    return graph, builder.warnings


__all__ = ["ADMIN_PREFIX", "DataNode", "GraphBuilder", "build_graph"]
