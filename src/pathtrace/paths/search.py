"""Attack-path search (build.md Phase 4, step 6).

For every entry and every classified data target, find up to a few shortest paths, at most `max_hops` long.
Search runs on a plain `DiGraph` projection, one edge per pair of nodes, because `shortest_simple_paths` does
not take multigraphs; the real edges are put back afterwards. This avoids the explosion of `all_simple_paths`.

Once an identity can read the target there is no point going on to another identity to reach the same
target, so search stops at the first reader: a path never detours through a second identity after the first
one already has the data.

Search runs twice. First over definite edges only. Then over all edges, keeping only the paths that use a
conditional edge, which are reported as conditional (drawn dashed, never mixed into the definite ranking).
"""

import hashlib
import itertools
from collections.abc import Iterator, Mapping, Sequence

import networkx as nx

from pathtrace.paths import score
from pathtrace.schemas import Edge, Graph, Node, Path

MAX_HOPS = 8
MAX_NODE_PATHS = 5  # per entry and target
MAX_EXPANSIONS = 16  # parallel-edge combinations per node path


def project(
    graph: Graph, *, include_conditional: bool
) -> tuple[nx.DiGraph, dict[tuple[str, str], list[Edge]]]:
    digraph = nx.DiGraph()
    digraph.add_nodes_from(n.id for n in graph.nodes)
    edges: dict[tuple[str, str], list[Edge]] = {}
    for edge in sorted(graph.edges, key=lambda e: (e.src, e.dst, e.type, e.key or "")):
        if edge.conditional and not include_conditional:
            continue
        digraph.add_edge(edge.src, edge.dst)
        edges.setdefault((edge.src, edge.dst), []).append(edge)
    return digraph, edges


def _enabled(previous: Edge | None, edge: Edge) -> bool:
    """A foothold edge needs the edge before it to be the port that enables it."""
    via = edge.attrs.get("via")
    return not via or (previous is not None and previous.key in via)


def expand(node_path: Sequence[str], edges: Mapping[tuple[str, str], list[Edge]]) -> Iterator[list[Edge]]:
    """Every consistent choice of one edge per hop."""

    def walk(index: int, chosen: list[Edge]) -> Iterator[list[Edge]]:
        if index == len(node_path) - 1:
            yield list(chosen)
            return
        for edge in edges[(node_path[index], node_path[index + 1])]:
            if _enabled(chosen[-1] if chosen else None, edge):
                chosen.append(edge)
                yield from walk(index + 1, chosen)
                chosen.pop()

    return itertools.islice(walk(0, []), MAX_EXPANSIONS)


def path_id(edges: Sequence[Edge]) -> str:
    """A name that stays the same for the same route, whatever else changes in the account."""
    text = "|".join(f"{e.src}>{e.dst}:{e.type}:{e.key or ''}" for e in edges)
    return "path-" + hashlib.sha1(text.encode()).hexdigest()[:8]  # noqa: S324 - a label, not security


def node_paths(digraph: nx.DiGraph, entry: str, target: str, max_hops: int) -> Iterator[list[str]]:
    if entry not in digraph or target not in digraph or not nx.has_path(digraph, entry, target):
        return
    for found in itertools.islice(nx.shortest_simple_paths(digraph, entry, target), MAX_NODE_PATHS):
        if len(found) - 1 > max_hops:
            break  # paths come out shortest first, so the rest are longer still
        yield found


def find_paths(graph: Graph, max_hops: int = MAX_HOPS) -> list[Path]:
    """Scored attack paths, highest risk first, definite paths before conditional ones with equal score."""
    nodes: dict[str, Node] = {n.id: n for n in graph.nodes}
    entries = sorted(n.id for n in graph.nodes if n.attrs.get("entry"))
    targets = sorted(n.id for n in graph.nodes if n.attrs.get("target"))
    found: dict[str, Path] = {}

    for include_conditional in (False, True):
        digraph, edges = project(graph, include_conditional=include_conditional)
        for target in targets:
            readers = {u for (u, v) in edges if v == target}
            pruned = digraph.copy()
            pruned.remove_edges_from(
                [(u, v) for u in readers for v in list(pruned.successors(u)) if v != target]
            )
            for entry in entries:
                if entry == target:
                    continue
                for nodes_on_path in node_paths(pruned, entry, target, max_hops):
                    for chain in expand(nodes_on_path, edges):
                        if include_conditional and not any(e.conditional for e in chain):
                            continue  # already found in the definite pass
                        pid = path_id(chain)
                        if pid in found:
                            continue
                        f = score.factors(nodes[entry], chain, nodes[target])
                        found[pid] = Path(
                            path_id=pid,
                            entry=entry,
                            target=target,
                            edges=chain,
                            score=round(score.risk(f), 2),
                            factors=f,
                        )
    return sorted(found.values(), key=lambda p: (-p.score, p.conditional, p.path_id))
