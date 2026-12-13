"""Data contracts: Snapshot, Event, Finding, Graph, Path, Alert, Patch, Untrusted.

Phase S1 (Suneesh). Changes need approval from both. See docs/build.md, Shared contracts.

Every string that came from AWS or a third party is either typed `Untrusted` or named in the
model's `UNTRUSTED_FIELDS`, so later stages quote it instead of obeying it.
"""

from pathtrace.schemas.alert import Alert, OtxContext, PathLink, Relation
from pathtrace.schemas.common import Actor, Contract, Severity
from pathtrace.schemas.event import ALWAYS_UNTRUSTED, Api, ErrorInfo, Event
from pathtrace.schemas.finding import Finding
from pathtrace.schemas.graph import (
    Confidence,
    Edge,
    EdgeRef,
    EdgeType,
    EvidenceSourceName,
    Graph,
    Node,
    Origin,
    Provenance,
)
from pathtrace.schemas.patch import Patch, PatchOp
from pathtrace.schemas.path import Factors, Path
from pathtrace.schemas.snapshot import Snapshot
from pathtrace.schemas.support import Decision, PolicyIssue, PolicyKind, TimeWindow, UndoRecord
from pathtrace.schemas.untrusted import Untrusted

__all__ = [
    "ALWAYS_UNTRUSTED",
    "Actor",
    "Alert",
    "Api",
    "Confidence",
    "Contract",
    "Decision",
    "Edge",
    "EdgeRef",
    "EdgeType",
    "ErrorInfo",
    "Event",
    "EvidenceSourceName",
    "Factors",
    "Finding",
    "Graph",
    "Node",
    "Origin",
    "OtxContext",
    "Patch",
    "PatchOp",
    "Path",
    "PathLink",
    "PolicyIssue",
    "PolicyKind",
    "Provenance",
    "Relation",
    "Severity",
    "Snapshot",
    "TimeWindow",
    "UndoRecord",
    "Untrusted",
]
