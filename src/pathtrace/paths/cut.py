"""The cheapest set of fixes: a minimum cut (build.md Phase 4, step 8).

Each removable edge has a capacity equal to its `fix_cost`. Entries join a super-source and targets a
super-sink through edges with no capacity, which NetworkX treats as infinite, so only real edges can be cut.
An edge with no `fix_cost` cannot be cut. A deletion is never offered.

Two details keep the answer honest:

* Parallel edges between the same pair of nodes must all be removed to disconnect the pair, so their costs
  add, and one uncuttable edge makes the whole pair uncuttable.
* A foothold edge (`via`) is only reachable through the port that enables it. The flow graph gives the
  security group one copy per port (`sg@tcp/22`), so closing port 22 is a cut and the other open ports do not
  add to its price. Without this, "close the SSH rule" would cost as much as every open rule on the group.

The cut is optimal only for this cost model, and the report must say so.
"""

from collections import defaultdict
from collections.abc import Iterable, Sequence

import networkx as nx

from pathtrace.schemas import Edge, EdgeRef, Graph

TIE_SCALE = 10_000  # larger than any path depth, so cost always outranks position


def _ident(edge: Edge) -> tuple[str, str, str, str]:
    return edge.src, edge.dst, edge.type, edge.key or ""


def flow_graph(
    graph: Graph, *, include_conditional: bool
) -> tuple[nx.DiGraph, dict[tuple[str, str], list[Edge]]]:
    """The graph as a flow network, and which original edges stand behind each flow edge."""
    edges = sorted((e for e in graph.edges if include_conditional or not e.conditional), key=_ident)
    guarded: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        guarded[edge.src].update(edge.attrs.get("via") or ())

    flow = nx.DiGraph()
    origin: dict[tuple[str, str], list[Edge]] = defaultdict(list)
    for edge in edges:
        sources = [f"{edge.src}@{k}" for k in edge.attrs["via"]] if edge.attrs.get("via") else [edge.src]
        target = (
            f"{edge.dst}@{edge.key}" if edge.dst in guarded and edge.key in guarded[edge.dst] else edge.dst
        )
        for source in sources:
            origin[(source, target)].append(edge)
    for (source, target), members in origin.items():
        costs = [m.attrs.get("fix_cost") for m in members]
        if any(c is None for c in costs):
            flow.add_edge(source, target)  # no capacity: cannot be cut
        else:
            flow.add_edge(source, target, capacity=sum(int(c) for c in costs if c is not None))
    return flow, origin


def minimum_cut(
    graph: Graph,
    entries: Iterable[str],
    targets: Iterable[str],
    *,
    include_conditional: bool = False,
) -> list[EdgeRef]:
    """The cheapest edges whose removal disconnects every entry from every target.

    Returns an empty list when there is nothing to cut (already disconnected) or when every cut would need an
    edge that cannot be removed.
    """
    flow, origin = flow_graph(graph, include_conditional=include_conditional)
    entry_set = {e for e in entries if e in flow}
    target_set = {t for t in targets if t in flow}
    if not entry_set or not target_set:
        return []
    for entry in sorted(entry_set):
        flow.add_edge("__source__", entry)
    for target in sorted(target_set):
        flow.add_edge(target, "__sink__")
    if not nx.has_path(flow, "__source__", "__sink__"):
        return []
    # Equal costs: prefer the edge nearest the entry, because fixing near the source breaks less downstream.
    depth = nx.single_source_shortest_path_length(flow, "__source__")
    for u, _v, data in flow.edges(data=True):
        if "capacity" in data:
            data["capacity"] = data["capacity"] * TIE_SCALE + depth.get(u, 0)
    try:
        _value, (reachable, unreachable) = nx.minimum_cut(flow, "__source__", "__sink__")
    except nx.NetworkXUnbounded:
        return []
    cut: dict[tuple[str, str, str, str], Edge] = {}
    for u in sorted(reachable):
        for v in sorted(flow.successors(u)):
            if v in unreachable:
                for edge in origin.get((u, v), ()):
                    cut[_ident(edge)] = edge
    return [cut[k].ref() for k in sorted(cut)]


def path_cut(edges: Sequence[Edge]) -> list[EdgeRef]:
    """The cheapest single edge of one path whose removal breaks that path (nearest the entry on a tie).

    This is the fix for the path itself. Other routes to the same data are other paths with their own fixes;
    `minimum_cut` is the answer to "stop every route at once". Empty when no edge on the path can be removed.
    """
    options = [
        (e.attrs["fix_cost"], index, e)
        for index, e in enumerate(edges)
        if e.attrs.get("fix_cost") is not None
    ]
    if not options:
        return []
    return [min(options, key=lambda option: option[:2])[2].ref()]


def cut_cost(graph: Graph, refs: Sequence[EdgeRef]) -> int | None:
    """What a set of fixes costs, or None if one of them cannot be removed."""
    wanted = set(refs)
    total = 0
    for edge in graph.edges:
        if edge.ref() in wanted:
            cost = edge.attrs.get("fix_cost")
            if cost is None:
                return None
            total += cost
    return total
