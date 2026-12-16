"""Shared code interfaces (Protocol classes) and their contracts.

Phase S1 (Suneesh), task S1.3. See docs/build-split.md, Shared interfaces.

Every phase is built and tested against these, never against another phase's unfinished code.
Each interface has a fake in `tests/fakes/`. Changing a signature needs a pull request approved by
both of us.

Where an interface is implemented, and who calls it:

    CollectorPlugin       N4            N4 snapshot writer
    Evaluator             S3            S4, S7
    PathEngine            S4            N5, S6, S7, S9
    EvidenceSource        N5            N5 resolver
    ProvenanceResolver    N5            S6, S9
    RulePredicate         S5            S5 offline engine, N6 Lambdas
    OtxCache              S6, N6        S6 OTX client
    AwsChecks             N7            S7 verifier (V5, V6)
    Executor              N7            S9 dashboard Approve button
    LlmProvider           S8, N7        S8 agent
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from pathtrace.schemas import (
    Decision,
    EdgeRef,
    Event,
    Graph,
    Patch,
    Path,
    PolicyIssue,
    PolicyKind,
    Snapshot,
    TimeWindow,
    UndoRecord,
)

if TYPE_CHECKING:
    import boto3


@runtime_checkable
class CollectorPlugin(Protocol):
    """Reads one AWS service with read-only calls. Implemented in N4 (`collect/`)."""

    name: str  # key in Snapshot.services, e.g. "iam"

    def collect(self, session: boto3.Session, region: str) -> dict[str, Any]:
        """Return the service's raw JSON. On AccessDenied, record a "not collected" marker, never nothing."""
        ...


@runtime_checkable
class Evaluator(Protocol):
    """Decides whether a principal may perform an action on a resource. Implemented in S3 (`iam_eval/`)."""

    def decide(
        self,
        principal: str,
        action: str,
        resource: str,
        ctx: Mapping[str, Any] | None = None,
    ) -> Decision:
        """`principal` and `resource` are ARNs (or "*"). `ctx` holds keys such as `aws:SourceIp`.

        An unresolved condition returns CONDITIONAL, never ALLOW.
        """
        ...


@runtime_checkable
class PathEngine(Protocol):
    """Turns a snapshot into a graph, finds attack paths and the cheapest fix. Implemented in S4."""

    def build(self, snapshot: Snapshot) -> Graph: ...

    def find_paths(self, graph: Graph) -> list[Path]:
        """Scored paths, highest risk first. Each path carries its own `best_cut`."""
        ...

    def best_cut(self, graph: Graph, paths: Sequence[Path]) -> list[EdgeRef]:
        """Cheapest edges whose removal disconnects every given path (optimal for the cost model only)."""
        ...


@runtime_checkable
class EvidenceSource(Protocol):
    """Looks up the events that changed a resource: Athena, LookupEvents or Config. Implemented in N5."""

    def events_for(self, resource: str, event_names: Sequence[str], window: TimeWindow) -> list[Event]:
        """Events touching `resource` whose `api.operation` is in `event_names`, oldest first."""
        ...


@runtime_checkable
class ProvenanceResolver(Protocol):
    """Finds the event that created each edge of each path. Implemented in N5 (`provenance/`)."""

    def annotate(self, paths: Sequence[Path], source: EvidenceSource) -> list[Path]:
        """Copies of `paths` with `provenance` on every edge, plus `birth_time` and `completing_event`."""
        ...

    def match_event_to_edge(self, event: Event) -> list[EdgeRef]:
        """The edges this event would create or change. Correlation uses it for `creates-edge`."""
        ...


@runtime_checkable
class RulePredicate(Protocol):
    """Exact logic of one detection rule, run offline and inside the Lambdas. Implemented in S5."""

    def matches(self, event: Event) -> bool: ...


@runtime_checkable
class OtxCache(Protocol):
    """Cache for AlienVault OTX lookups. SQLite in S6 (local), DynamoDB in N6 (AWS)."""

    def get(self, ip: str) -> dict[str, Any] | None:
        """The cached value, or None when missing or expired."""
        ...

    def put(self, ip: str, value: dict[str, Any], ttl_hours: float) -> None: ...


@runtime_checkable
class AwsChecks(Protocol):
    """AWS's own engines as the verifier's second opinion (V5, V6). Implemented in N7."""

    def validate_policy(self, doc: Mapping[str, Any], kind: PolicyKind) -> list[PolicyIssue]:
        """IAM Access Analyzer policy validation. V5 fails on any issue with `blocking` True."""
        ...

    def simulate(self, policies: Sequence[Mapping[str, Any]], action: str, resource: str) -> Decision:
        """`iam:SimulateCustomPolicy` over the given policy documents."""
        ...

    def check_no_new_access(self, old: Mapping[str, Any], new: Mapping[str, Any], kind: PolicyKind) -> bool:
        """IAM Access Analyzer `CheckNoNewAccess`. True (PASS) when `new` grants nothing `old` did not."""
        ...

    def check_access_not_granted(
        self, doc: Mapping[str, Any], actions: Sequence[str], kind: PolicyKind, resources: Sequence[str] = ()
    ) -> bool:
        """IAM Access Analyzer `CheckAccessNotGranted`. True (PASS) when `doc` grants none of `actions`.

        With `resources`, only access to those resources counts. Reachability Analyzer is not available on
        the Free plan (docs/aws-account-notes.md), so network fixes have no AWS second opinion.
        """
        ...


@runtime_checkable
class Executor(Protocol):
    """The only code allowed to change AWS. Implemented in N7 (`patch/executor.py`)."""

    def apply(self, patch: Patch) -> UndoRecord:
        """Save the undo record first, then apply every operation."""
        ...

    def undo(self, record: UndoRecord) -> None: ...


@runtime_checkable
class LlmProvider(Protocol):
    """One LLM behind a common call. Ollama and a free API in S8, Bedrock in N7."""

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        """`messages` are {"role", "content"} pairs; `schema` is a JSON Schema. Returns JSON that fits it."""
        ...
