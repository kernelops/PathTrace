"""The Attack paths page: ranked rows, one path in full, the merged graph and the account graph.

Every node and edge carries all its attributes, its evidence JSON (capped), the lab's `planted` tag split into
read-only tags, the ATT&CK techniques the mapping tables give it, and the paths that use it.
"""

import re
from collections import Counter
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Scan, Workspace
from pathtrace.mitre.mapping import techniques_for_edge, techniques_for_path
from pathtrace.paths.score import band
from pathtrace.schemas import Edge, Node
from pathtrace.schemas import Path as AttackPath
from pathtrace.web.payloads import evidence_fields, histogram, iso, kind_of, planted_tags


def lab_tag(item: Node | Edge) -> str | None:
    """The lab's answer-key tag on a node or edge, such as 'P1.P2'. The page shows it read-only.

    This is the only place in `pathtrace.web` that reads the tag, and nothing here decides anything with it
    (`tests/unit/test_no_planted.py` pins both facts).
    """
    return item.planted


def edge_text(edge: Edge) -> str:
    return edge.type + (f" {edge.key}" if edge.key else "")


def _tag_order(tag: str) -> tuple[int, str]:
    return (int(re.sub(r"\D", "", tag) or 0), tag)


def _band_counts(paths: list[AttackPath]) -> dict[str, int]:
    found = Counter(band(p.score).value for p in paths)
    return {s: found.get(s, 0) for s in views.SEVERITIES}


def node_item(node: Node) -> dict[str, Any]:
    return {
        "id": node.id,
        "label": views.short_name(node.id),
        "type": node.type,
        "kind": kind_of(node.type),
        "arn": node.attrs.get("arn"),
        "sensitivity": node.attrs.get("sensitivity"),
        "attrs": node.attrs,
        **evidence_fields(node.evidence),
        "planted": lab_tag(node),
        "planted_tags": planted_tags(lab_tag(node)),
    }


def edge_item(edge: Edge, types: dict[str, str]) -> dict[str, Any]:
    return {
        "src": edge.src,
        "dst": edge.dst,
        "type": edge.type,
        "key": edge.key or "",
        "label": edge_text(edge),
        "conditional": edge.conditional,
        "attrs": edge.attrs,
        "fix": str(edge.attrs.get("fix") or ""),
        "fix_cost": edge.attrs.get("fix_cost"),
        **evidence_fields(edge.evidence),
        "planted": lab_tag(edge),
        "planted_tags": planted_tags(lab_tag(edge)),
        "techniques": techniques_for_edge(edge, types),
        "provenance": edge.provenance.model_dump(mode="json") if edge.provenance else None,
    }


def _types(scan: Scan) -> dict[str, str]:
    return {n.id: n.type for n in scan.graph.nodes}


def _path_tags(path: AttackPath, nodes: dict[str, Node]) -> list[str]:
    tags = {t for e in path.edges for t in planted_tags(lab_tag(e))}
    tags |= {
        t
        for n in dict.fromkeys(x for e in path.edges for x in (e.src, e.dst))
        for t in planted_tags(lab_tag(nodes[n]))
    }
    return sorted(tags, key=_tag_order)


def rows(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    base = views.attack_paths(ws, name)
    types = _types(scan)
    nodes = {n.id: n for n in scan.graph.nodes}
    by_id = {p.path_id: p for p in scan.paths}
    out = []
    for row in base["rows"]:
        path = by_id[row["path_id"]]
        out.append(
            {
                **row,
                "entry_type": types.get(path.entry, ""),
                "target_type": types.get(path.target, ""),
                "entry_kind": kind_of(types.get(path.entry, "")),
                "target_kind": kind_of(types.get(path.target, "")),
                "planted": _path_tags(path, nodes),
                "techniques": techniques_for_path(path, scan.graph),
                "cheapest_fix_edges": [
                    {"src": c.src, "dst": c.dst, "type": c.type, "key": c.key or ""} for c in path.best_cut
                ],
                "birth_time": iso(path.birth_time),
            }
        )
    return {
        "scan": name,
        "rows": out,
        "warnings": base["warnings"],
        "by_band": _band_counts(scan.paths),
        "histogram": histogram(p.score for p in scan.paths),
    }


def _score_steps(path: AttackPath) -> list[dict[str, Any]]:
    f = path.factors
    boost = 1 + 0.25 * f.T + 0.5 * f.O
    base = f.E * f.I * f.A
    return [
        {"label": "E exposure", "value": f.E, "running": round(f.E, 4)},
        {"label": "x I impact", "value": f.I, "running": round(f.E * f.I, 4)},
        {"label": "x A ease", "value": f.A, "running": round(base, 4)},
        {"label": "x (1 + 0.25 T + 0.5 O)", "value": round(boost, 4), "running": round(base * boost, 4)},
        {"label": "cap at 1, times 100", "value": path.score, "running": path.score},
    ]


def detail(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    scan = ws.scan(name)
    path = scan.path(path_id)
    if path is None:
        return None
    base = views.path_detail(ws, name, path_id)
    assert base is not None  # noqa: S101 - the path exists
    types = _types(scan)
    nodes = {n.id: n for n in scan.graph.nodes}
    order = list(dict.fromkeys(n for e in path.edges for n in (e.src, e.dst)))
    cut = set(path.best_cut)
    edges = []
    for index, edge in enumerate(path.edges):
        edges.append({"index": index, **edge_item(edge, types), "in_cheapest_cut": edge.ref() in cut})
    return {
        **{k: v for k, v in base.items() if k not in ("dot", "edges")},
        "scan": name,
        "entry": path.entry,
        "target": path.target,
        "entry_label": views.short_name(path.entry),
        "target_label": views.short_name(path.target),
        "entry_type": types.get(path.entry, ""),
        "target_type": types.get(path.target, ""),
        "conditional": path.conditional,
        "hops": len(path.edges),
        "nodes": [
            {
                **node_item(nodes[n]),
                "role": "entry" if n == path.entry else "target" if n == path.target else "",
            }
            for n in order
        ],
        "edges": edges,
        "best_cut": [
            {
                "src": c.src,
                "dst": c.dst,
                "type": c.type,
                "key": c.key or "",
                "label": f"{c.type} {c.src} -> {c.dst}",
            }
            for c in path.best_cut
        ],
        "birth_time": iso(path.birth_time),
        "completing_event": path.completing_event.model_dump(mode="json") if path.completing_event else None,
        "planted": _path_tags(path, nodes),
        "techniques": techniques_for_path(path, scan.graph),
        "score_steps": _score_steps(path),
        "chain": chain(ws, name, path_id),
    }


def enrich(graph: dict[str, Any], scan: Scan) -> dict[str, Any]:
    """Add attributes, evidence, tags, techniques and path ids to the nodes and edges of a views graph."""
    nodes = {n.id: n for n in scan.graph.nodes}
    edges = {(e.src, e.dst, e.type, e.key or ""): e for e in scan.graph.edges}
    types = _types(scan)
    node_paths: dict[str, list[str]] = {}
    edge_paths: dict[int, list[str]] = {}
    for p in graph["paths"]:
        for n in p["nodes"]:
            node_paths.setdefault(n, []).append(p["id"])
        for e in p["edges"]:
            edge_paths.setdefault(e, []).append(p["id"])
    for n in graph["nodes"]:
        n.update({**node_item(nodes[n["id"]]), "role": n["role"], "path_ids": node_paths.get(n["id"], [])})
    for e in graph["edges"]:
        edge = edges[(e["src"], e["dst"], e["type"], e["key"])]
        e.update({**edge_item(edge, types), "status": e["status"], "path_ids": edge_paths.get(e["id"], [])})
    return graph


def chain(ws: Workspace, name: str, path_id: str, removed: list[Any] | None = None) -> dict[str, Any] | None:
    data = views.chain(ws, name, path_id, removed=removed or ())
    return enrich(data, ws.scan(name)) if data else None


def merged_graph(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    data = enrich(views.attack_graph(ws, name), scan)
    # views builds the node list from a set, whose order changes from run to run: sort it
    data["nodes"].sort(key=lambda n: n["id"])
    data.update(
        scan=name,
        counts={
            "nodes": len(data["nodes"]),
            "edges": len(data["edges"]),
            "paths": len(data["paths"]),
            "cut_edges": sum(e["status"] == "cut" for e in data["edges"]),
            "edge_types": dict(Counter(e["type"] for e in data["edges"])),
            "node_kinds": dict(Counter(n["kind"] for n in data["nodes"])),
        },
    )
    return data


def account_graph(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    types = _types(scan)
    in_paths_nodes: dict[str, list[str]] = {}
    in_paths_edges: dict[tuple[str, str, str, str], list[str]] = {}
    cut: set[tuple[str, str, str, str]] = set()
    for p in scan.paths:
        for n in dict.fromkeys(x for e in p.edges for x in (e.src, e.dst)):
            in_paths_nodes.setdefault(n, []).append(p.path_id)
        for e in p.edges:
            in_paths_edges.setdefault((e.src, e.dst, e.type, e.key or ""), []).append(p.path_id)
        cut |= {(c.src, c.dst, c.type, c.key or "") for c in p.best_cut}
    out_degree = Counter(e.src for e in scan.graph.edges)
    in_degree = Counter(e.dst for e in scan.graph.edges)
    nodes = [
        {
            **node_item(n),
            "path_ids": in_paths_nodes.get(n.id, []),
            "in_degree": in_degree[n.id],
            "out_degree": out_degree[n.id],
        }
        for n in scan.graph.nodes
    ]
    edges = []
    for i, edge in enumerate(scan.graph.edges):
        key = (edge.src, edge.dst, edge.type, edge.key or "")
        edges.append(
            {
                "id": i,
                **edge_item(edge, types),
                "status": "cut" if key in cut else "conditional" if edge.conditional else "normal",
                "path_ids": in_paths_edges.get(key, []),
            }
        )
    edge_types = Counter(e["type"] for e in edges)
    return {
        "scan": name,
        "nodes": nodes,
        "edges": edges,
        "counts": {
            "nodes": len(nodes),
            "edges": len(edges),
            "edges_in_paths": sum(bool(e["path_ids"]) for e in edges),
            "nodes_in_paths": sum(bool(n["path_ids"]) for n in nodes),
            "edge_types": dict(edge_types),
            "node_types": dict(Counter(n["type"] for n in nodes)),
            "node_kinds": dict(Counter(n["kind"] for n in nodes)),
        },
    }
