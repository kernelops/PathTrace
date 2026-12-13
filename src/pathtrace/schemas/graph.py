"""Graph: identities, network, compute and data as nodes and edges. Produced by graph (S4)."""

from typing import Any, Literal, Self

from pydantic import AwareDatetime, ConfigDict, Field, model_validator

from pathtrace.schemas.common import Contract
from pathtrace.schemas.untrusted import Untrusted

# Edge types from plan section 9.1. Adding one needs a pull request approved by both of us.
EdgeType = Literal[
    "reaches",  # traffic can flow from A to B on a port
    "attached-to",  # security group on instance
    "uses",  # role on instance, function runs as role
    "member-of",  # user in group
    "has-policy",  # principal holds policy
    "can-assume",  # trust policy lets A assume role B
    "can-access",  # identity may perform actions on a resource
    "decrypts",  # principal may use a KMS key
    "exposes",  # resource open to the internet or to anyone
    "can-become",  # escalation by technique E1 to E8 (derived)
    "observed",  # traffic or API call actually seen
]

Confidence = Literal["confirmed", "inferred", "unknown"]
Origin = Literal["iac", "manual", "automation"]
EvidenceSourceName = Literal["cloudtrail-s3", "cloudtrail-lookup", "config"]


class Provenance(Contract):
    """The change that made an edge true (plan section 10.2). Produced by provenance (N5).

    Confidence: `confirmed` means the event was found in validated logs after the trail started;
    `inferred` means Config history only, or reconstructed from event order; `unknown` means the
    edge predates the evidence window or its event type is not logged. An actor is never guessed.
    """

    confidence: Confidence
    evidence_source: EvidenceSourceName | None = None
    validated: bool = False  # the log digests passed `validate-logs` for this window
    event_id: str | None = None
    event_name: str | None = None
    time: AwareDatetime | None = None
    actor: str | None = None  # ARN
    source_ip: Untrusted | None = None
    user_agent: Untrusted | None = None
    origin: Origin | None = None
    drift: bool = False  # manual change to a Terraform-managed resource
    reason: str | None = None  # why there is no event, e.g. "created before the trail started"

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.event_id is None and not self.reason:
            raise ValueError("an edge needs an event_id or a stated reason")
        if self.confidence == "confirmed" and not (self.event_id and self.time and self.validated):
            raise ValueError("confirmed needs event_id, time and validated=True")
        return self


class EdgeRef(Contract):
    """Points at one edge. `key` tells parallel edges apart (for example "tcp/22" and "tcp/80")."""

    model_config = ConfigDict(frozen=True)

    src: str
    dst: str
    type: EdgeType
    key: str | None = None


class Node(Contract):
    UNTRUSTED_FIELDS = ("attrs", "evidence")

    id: str  # e.g. "internet", "sg:pt-web", "role:web-role", "s3:pt-customer-data-SUFFIX"
    type: str  # e.g. "internet", "security-group", "instance", "role", "bucket"
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)  # the raw JSON this node was built from
    # The `pathtrace:planted` tag, kept for scoring against the answer key only.
    # The engine must never read it to make a decision.
    planted: str | None = None


class Edge(Contract):
    UNTRUSTED_FIELDS = ("attrs", "evidence")

    src: str
    dst: str
    type: EdgeType
    key: str | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)  # e.g. {"port": 22, "fix_cost": 1}
    conditional: bool = False  # depends on a condition the evaluator could not resolve
    evidence: dict[str, Any] = Field(default_factory=dict)
    planted: str | None = None  # see Node.planted
    provenance: Provenance | None = None

    def ref(self) -> EdgeRef:
        return EdgeRef(src=self.src, dst=self.dst, type=self.type, key=self.key)


class Graph(Contract):
    nodes: list[Node]
    edges: list[Edge]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate node id")
        known = set(ids)
        seen: set[EdgeRef] = set()
        for e in self.edges:
            if e.src not in known or e.dst not in known:
                raise ValueError(f"edge {e.src} -> {e.dst} refers to an unknown node")
            ref = e.ref()
            if ref in seen:
                raise ValueError(f"duplicate edge {ref.src} -> {ref.dst} ({ref.type}, key={ref.key})")
            seen.add(ref)
        return self
