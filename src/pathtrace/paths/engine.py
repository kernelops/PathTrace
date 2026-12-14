"""The path engine: implements `pathtrace.interfaces.PathEngine` (phase S4)."""

import os
from collections.abc import Callable, Iterable, Sequence
from typing import Any

import yaml

from pathtrace.graph.build import build_graph
from pathtrace.graph.judge import Judge
from pathtrace.iam_eval import IamEvaluator
from pathtrace.paths import search
from pathtrace.paths.cut import minimum_cut, path_cut
from pathtrace.schemas import EdgeRef, Graph, Path, Snapshot

EvaluatorFactory = Callable[[Snapshot], Any]


def default_evaluator(snapshot: Snapshot) -> IamEvaluator:
    # The outside attacker controls their own account, so their side of a cross-account request always allows.
    return IamEvaluator(snapshot, external_callers_allow=True)


def load_assumed_breach(path: str | os.PathLike[str]) -> list[str]:
    """Read `labs/assumed_breach.yaml`: identities (by name or ARN) whose credentials are assumed leaked."""
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    names = data.get("assumed_breach") or []
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise ValueError(f"{path}: 'assumed_breach' must be a list of names")
    return names


class AttackPathEngine:
    """Builds the graph from a snapshot, finds and scores attack paths, and finds the cheapest fix.

    `evaluator_factory` makes the IAM evaluator for a snapshot; tests pass a fake. `assumed_breach` names
    identities the analysis starts from as if their credentials had leaked (this is how P6 to P9 and P11
    become paths). Problems that do not stop the build, such as a name that is not in the snapshot, are
    collected in `warnings`.
    """

    def __init__(
        self,
        evaluator_factory: EvaluatorFactory = default_evaluator,
        assumed_breach: Iterable[str] = (),
        max_hops: int = search.MAX_HOPS,
    ) -> None:
        self.evaluator_factory = evaluator_factory
        self.assumed_breach = tuple(assumed_breach)
        self.max_hops = max_hops
        self.warnings: list[str] = []

    def build(self, snapshot: Snapshot) -> Graph:
        judge = Judge(self.evaluator_factory(snapshot))
        graph, self.warnings = build_graph(snapshot, judge, self.assumed_breach)
        return graph

    def find_paths(self, graph: Graph) -> list[Path]:
        """Scored paths, highest risk first. Each carries the cheapest edge whose removal breaks that path."""
        return [
            p.model_copy(update={"best_cut": path_cut(p.edges)})
            for p in search.find_paths(graph, self.max_hops)
        ]

    def best_cut(self, graph: Graph, paths: Sequence[Path]) -> list[EdgeRef]:
        """Cheapest edges whose removal stops every route from these paths' entries to their targets.

        Optimal for the cost model only. For the fix to a single path, use that path's own `best_cut`.
        """
        if not paths:
            return []
        return minimum_cut(
            graph,
            [p.entry for p in paths],
            [p.target for p in paths],
            include_conditional=any(p.conditional for p in paths),
        )
