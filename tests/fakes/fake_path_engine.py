"""Fake PathEngine: returns a canned graph, paths and cut, so N5, S6, S7 and S9 can run before S4 exists."""

from collections.abc import Sequence

from pathtrace.schemas import EdgeRef, Graph, Path, Snapshot


class FakePathEngine:
    def __init__(
        self,
        graph: Graph | None = None,
        paths: Sequence[Path] = (),
        cut: Sequence[EdgeRef] = (),
    ) -> None:
        self.graph = graph if graph is not None else Graph(nodes=[], edges=[])
        self.paths = list(paths)
        self.cut = list(cut)
        self.snapshots: list[Snapshot] = []

    def build(self, snapshot: Snapshot) -> Graph:
        self.snapshots.append(snapshot)
        return self.graph

    def find_paths(self, graph: Graph) -> list[Path]:
        return sorted(self.paths, key=lambda p: p.score, reverse=True)

    def best_cut(self, graph: Graph, paths: Sequence[Path]) -> list[EdgeRef]:
        return list(self.cut)
