"""What each page shows, as plain Python (phase S9, task S9.1).

Every function takes a `Workspace` and returns dicts, lists and numbers. Nothing here imports Streamlit, so
each page's content is tested without a browser, and the report generator reads the same views the dashboard
does, so the two cannot disagree. The Streamlit files in `pages/` only lay these values out.

Text that came from the account (names, tags, descriptions, pulse names, details) is passed through unchanged
and is only ever shown as plain text. The pages never render it as markdown or HTML, and the report escapes
it.
"""

import io
import json
import math
import re
import statistics
import tempfile
import zipfile
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import datetime
from pathlib import Path as Path_
from typing import Any

from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.join import correlate_all
from pathtrace.correlate.rescore import rescore
from pathtrace.correlate.sessions import stitch, tactic_map
from pathtrace.dashboard.workspace import Workspace
from pathtrace.detect import compiler
from pathtrace.detect.offline import OfflineEngine
from pathtrace.detect.rules import load_rules
from pathtrace.enrich.cache import SqliteOtxCache
from pathtrace.enrich.otx import OtxClient
from pathtrace.patch.baseline import BaselineGenerator
from pathtrace.paths.score import band
from pathtrace.posture.engine import load_metadata
from pathtrace.schemas import Edge, EdgeRef, Path, Provenance
from pathtrace.verify.bundle import diff_json, write_bundle
from pathtrace.verify.pipeline import Remediation, remediate

SEVERITIES = ("critical", "high", "medium", "low")
MAX_EVIDENCE = 400


def _counts(values: Iterable[str]) -> dict[str, int]:
    found = Counter(values)
    return {s: found.get(s, 0) for s in SEVERITIES}


def _rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _short(value: Any, limit: int = MAX_EVIDENCE) -> str:
    text = json.dumps(value, default=str, sort_keys=True)
    return text if len(text) <= limit else text[:limit] + "..."


def _edge_label(edge: Edge | EdgeRef) -> str:
    return f"{edge.type} {edge.src} -> {edge.dst}" + (f" [{edge.key}]" if edge.key else "")


# ---------- Overview ----------


def overview(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    definite = [p for p in scan.paths if not p.conditional]
    trend = []
    for other in ws.names():
        s = ws.scan(other)
        trend.append(
            {
                "scan": other,
                "collected_at": s.snapshot.collected_at.isoformat(),
                "findings": len(s.result.findings),
                "critical_findings": sum(f.severity.value == "critical" for f in s.result.findings),
                "paths": len(s.paths),
                "top_score": max((p.score for p in s.paths), default=0.0),
            }
        )
    hygiene = ws.hygiene()
    spend = hygiene.spend if hygiene else None
    return {
        "scan": name,
        "collected_at": scan.snapshot.collected_at.isoformat(),
        "region": scan.snapshot.region,
        "checks_run": len(scan.result.checks_run),
        "checks_skipped": len(scan.result.skipped),
        "findings": len(scan.result.findings),
        "findings_by_severity": _counts(f.severity.value for f in scan.result.findings),
        "paths": len(scan.paths),
        "paths_by_severity": _counts(band(p.score).value for p in definite),
        "conditional_paths": len(scan.paths) - len(definite),
        "top_paths": [
            {
                "path_id": p.path_id,
                "score": p.score,
                "band": band(p.score).value,
                "route": f"{short_name(p.entry)} → {short_name(p.target)}",
                "hops": len(p.edges),
            }
            for p in scan.paths[:5]
        ],
        "trend": trend,
        "warnings": list(scan.warnings),
        "spend": (
            {
                "month_to_date_usd": spend.month_to_date_usd,
                "budget_usd": spend.budget_usd,
                "percent": round(100 * spend.month_to_date_usd / spend.budget_usd, 1),
            }
            if spend
            else None
        ),
    }


# ---------- Findings ----------


def findings(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    meta = load_metadata()
    rows = []
    for f in sorted(
        scan.result.findings, key=lambda f: (_rank(f.severity.value), f.check_id, f.resource_arn)
    ):
        m = meta.get(f.check_id)
        rows.append(
            {
                "check_id": f.check_id,
                "title": f.title or (m.title if m else ""),
                "severity": f.severity.value,
                "service": m.service if m else "",
                "cis_area": m.cis_area if m else "",
                "cis_ref": f.cis_ref or "",
                "resource": f.resource_arn,
                "fix_hint": f.fix_hint,
                "evidence": _short(f.evidence),
            }
        )
    by_check = Counter(f.check_id for f in scan.result.findings)
    skipped = {s.check_id: s.reason for s in scan.result.skipped}
    catalogue = [
        {
            "check_id": cid,
            "title": m.title,
            "severity": m.severity.value,
            "cis_area": m.cis_area,
            "level": m.level,
            "result": f"skipped: {skipped[cid]}"
            if cid in skipped
            else f"{by_check[cid]} finding(s)"
            if by_check[cid]
            else "pass",
        }
        for cid, m in sorted(meta.items())
    ]
    return {
        "scan": name,
        "rows": rows,
        "catalogue": catalogue,
        "by_cis_area": dict(Counter(r["cis_area"] for r in rows)),
        "skipped": [{"check_id": s.check_id, "reason": s.reason} for s in scan.result.skipped],
        "checks_run": len(scan.result.checks_run),
    }


# ---------- Attack paths ----------


def _dot(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def path_dot(path: Path, *, cut: Iterable[EdgeRef] = (), removed: Iterable[EdgeRef] = ()) -> str:
    """The path as a Graphviz graph. The cheapest cut is red, edges a patch removed are grey and dashed."""
    cut_refs, gone = set(cut), set(removed)
    lines = ["digraph path {", "  rankdir=LR;", '  node [shape=box, style=rounded, fontname="Helvetica"];']
    for node in dict.fromkeys(n for e in path.edges for n in (e.src, e.dst)):
        shape = ' shape=doubleoctagon style=filled fillcolor="#fde2e2"' if node == path.target else ""
        shape = ' style=filled fillcolor="#e2f0fd"' if node == path.entry else shape
        lines.append(f'  "{_dot(node)}" [{shape.strip()}];')
    for e in path.edges:
        label = e.type + (f" {e.key}" if e.key else "")
        attrs = [f'label="{_dot(label)}"']
        if e.ref() in gone:
            attrs += ["style=dashed", 'color="#999999"', 'fontcolor="#999999"']
        elif e.ref() in cut_refs:
            attrs += ['color="#d62728"', 'fontcolor="#d62728"', "penwidth=2"]
        elif e.conditional:
            attrs += ["style=dotted"]
        lines.append(f'  "{_dot(e.src)}" -> "{_dot(e.dst)}" [{", ".join(attrs)}];')
    lines.append("}")
    return "\n".join(lines)


# ---------- interactive graphs (plain data; dashboard/charts.py draws it) ----------

NODE_KIND = {
    "internet": "entry",
    "external-principal": "entry",
    "user": "identity",
    "escalated-identity": "identity",
    "role": "role",
    "security-group": "network",
    "api-route": "network",
    "instance": "compute",
    "function": "compute",
    "bucket": "data",
    "table": "data",
    "secret": "data",
    "snapshot": "data",
}
_ACCOUNT_SUFFIX = re.compile(r"-\d{12}\b")


def short_name(node_id: str) -> str:
    """A node id without the account-number suffix the lab adds to bucket names."""
    return _ACCOUNT_SUFFIX.sub("", node_id)


def path_label(path: Path) -> str:
    """How a person reads a path: score, where it starts, where it ends."""
    return f"{path.score:.0f}  {short_name(path.entry)} → {short_name(path.target)}  ({len(path.edges)} hops)"


def path_labels(ws: Workspace, name: str) -> dict[str, str]:
    return {p.path_id: path_label(p) for p in ws.scan(name).paths}


def _kind(types: dict[str, str], node_id: str) -> str:
    return NODE_KIND.get(types.get(node_id, ""), "other")


def chain(
    ws: Workspace, name: str, path_id: str, *, removed: Iterable[Sequence[Any]] = ()
) -> dict[str, Any] | None:
    """One path laid out left to right: its nodes, its edges, the cheapest cut and any removed edges."""
    scan = ws.scan(name)
    path = scan.path(path_id)
    if path is None:
        return None
    types = {n.id: n.type for n in scan.graph.nodes}
    order = list(dict.fromkeys(n for e in path.edges for n in (e.src, e.dst)))
    where = {node: (i, 0.0) for i, node in enumerate(order)}
    cut = {(c.src, c.dst, c.type, c.key) for c in path.best_cut}
    gone = {tuple(r) for r in removed}
    return {
        "nodes": [
            {
                "id": n,
                "label": short_name(n),
                "kind": _kind(types, n),
                "x": x,
                "y": y,
                "paths": 1,
                "role": "entry" if n == path.entry else "target" if n == path.target else "",
            }
            for n, (x, y) in where.items()
        ],
        "edges": [
            {
                "src": e.src,
                "dst": e.dst,
                "type": e.type,
                "key": e.key or "",
                "label": e.type + (f" {e.key}" if e.key else ""),
                "x": where[e.src][0],
                "y": where[e.src][1],
                "x2": where[e.dst][0],
                "y2": where[e.dst][1],
                "status": "removed"
                if (e.src, e.dst, e.type, e.key) in gone
                else "cut"
                if (e.src, e.dst, e.type, e.key) in cut
                else "conditional"
                if e.conditional
                else "normal",
                "paths": 1,
            }
            for e in path.edges
        ],
    }


def attack_graph(ws: Workspace, name: str) -> dict[str, Any]:
    """Every attack path of a scan merged into one picture, in columns by distance from the entry point."""
    scan = ws.scan(name)
    types = {n.id: n.type for n in scan.graph.nodes}
    depth: dict[str, int] = {}
    node_paths: Counter[str] = Counter()
    edge_paths: Counter[tuple[str, str, str, str]] = Counter()
    cut: set[tuple[str, str, str, str]] = set()
    for path in scan.paths:
        order = list(dict.fromkeys(n for e in path.edges for n in (e.src, e.dst)))
        for i, node in enumerate(order):
            depth[node] = min(depth.get(node, i), i)
        node_paths.update(set(order))
        edge_paths.update({(e.src, e.dst, e.type, e.key or "") for e in path.edges})
        cut |= {(c.src, c.dst, c.type, c.key or "") for c in path.best_cut}
    columns: dict[int, list[str]] = {}
    for node, d in depth.items():
        columns.setdefault(d, []).append(node)
    where: dict[str, tuple[float, float]] = {}
    for d, nodes in columns.items():
        nodes.sort(
            key=lambda n: (
                list(NODE_KIND.values()).index(_kind(types, n))
                if _kind(types, n) in NODE_KIND.values()
                else 99,
                n,
            )
        )
        for i, node in enumerate(nodes):
            where[node] = (float(d), (len(nodes) - 1) / 2 - i)
    return {
        "nodes": [
            {
                "id": n,
                "label": short_name(n),
                "kind": _kind(types, n),
                "x": x,
                "y": y,
                "paths": node_paths[n],
                "role": "",
            }
            for n, (x, y) in where.items()
        ],
        "edges": [
            {
                "src": s,
                "dst": d,
                "type": ty,
                "key": k,
                "label": ty + (f" {k}" if k else ""),
                "x": where[s][0],
                "y": where[s][1],
                "x2": where[d][0],
                "y2": where[d][1],
                "status": "cut" if (s, d, ty, k) in cut else "normal",
                "paths": count,
            }
            for (s, d, ty, k), count in edge_paths.items()
        ],
        "paths_through": {
            n: [p.path_id for p in scan.paths if any(n in (e.src, e.dst) for e in p.edges)] for n in where
        },
    }


def attack_paths(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    rows = []
    for rank, p in enumerate(scan.paths, 1):
        rows.append(
            {
                "rank": rank,
                "path_id": p.path_id,
                "route": f"{short_name(p.entry)} → {short_name(p.target)}",
                "score": p.score,
                "band": band(p.score).value,
                "conditional": p.conditional,
                "entry": p.entry,
                "target": p.target,
                "hops": len(p.edges),
                **{k: v for k, v in p.factors.model_dump().items()},
                "cheapest_fix": "; ".join(_edge_label(c) for c in p.best_cut),
            }
        )
    return {"scan": name, "rows": rows, "warnings": list(scan.warnings)}


def path_detail(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    scan = ws.scan(name)
    path = scan.path(path_id)
    if path is None:
        return None
    f = path.factors
    base = f.E * f.I * f.A
    return {
        "path_id": path.path_id,
        "score": path.score,
        "band": band(path.score).value,
        "route": f"{path.entry} -> {path.target}",
        "factors": f.model_dump(),
        "breakdown": [
            {
                "factor": "E exposure",
                "value": f.E,
                "meaning": "how open the entry is (internet 1.0, outside account 0.7, assumed breach 0.4)",
            },
            {"factor": "I impact", "value": f.I, "meaning": "data sensitivity times privilege"},
            {"factor": "A ease", "value": f.A, "meaning": "fewer hops and no credential needed score higher"},
            {
                "factor": "T threat",
                "value": f.T,
                "meaning": "OTX pulses on the source address of related activity",
            },
            {
                "factor": "O observed",
                "value": f.O,
                "meaning": "an edge was used in the last 24 hours by someone outside its baseline",
            },
        ],
        "formula": (
            f"100 x min(1, {f.E} x {f.I} x {f.A} x (1 + 0.25 x {f.T} + 0.5 x {f.O})) = {path.score}"
            f"  (base {base:.3f})"
        ),
        "edges": [
            {
                "from": e.src,
                "to": e.dst,
                "type": e.type,
                "key": e.key or "",
                "conditional": e.conditional,
                "fix": e.attrs.get("fix") or "",
                "fix_cost": e.attrs.get("fix_cost"),
                "in_cheapest_cut": e.ref() in set(path.best_cut),
            }
            for e in path.edges
        ],
        "cheapest_cut": [_edge_label(c) for c in path.best_cut],
        "dot": path_dot(path, cut=path.best_cut),
    }


def remediation(ws: Workspace, name: str, path_id: str) -> Remediation | None:
    """The baseline's fix for a path, verified. Computed once and kept."""
    scan = ws.scan(name)
    path = scan.path(path_id)
    if path is None:
        return None
    verifier = ws.verifier(name)

    def make() -> Remediation:
        return remediate(
            verifier, BaselineGenerator(verifier.snapshot, verifier.before_graph, verifier.replay), path
        )

    return ws.memo(f"fix:{name}:{path_id}", make)  # type: ignore[no-any-return]


def propose_fix(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    saved = ws.precomputed(name, path_id)
    if saved is not None:
        return saved["propose"]  # type: ignore[no-any-return]
    return compute_propose_fix(ws, name, path_id)


def compute_propose_fix(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    """The baseline's fix for a path, computed now (slow on a real account: it rebuilds the graph per try)."""
    result = remediation(ws, name, path_id)
    if result is None:
        return None
    chosen = result.chosen
    last = chosen or (result.attempts[-1] if result.attempts else None)
    verdict = last.verdict if last else None
    return {
        "path_id": path_id,
        "verified": result.verified,
        "patch": chosen.patch.model_dump(mode="json") if chosen and chosen.patch else None,
        "checks": [
            {"id": c.id, "name": c.name, "status": c.status, "reason": str(c.reason)}
            for c in (verdict.checks if verdict else [])
        ],
        "warnings": [str(w) for w in (verdict.warnings if verdict else [])],
        "replay_size": verdict.replay_size if verdict else 0,
        "replay_applicable": verdict.replay_applicable if verdict else 0,
        "complete": bool(verdict and verdict.complete),
        "tried": [
            {"patch_id": a.verdict.patch_id, "passed": a.verdict.passed, "feedback": str(a.verdict.feedback)}
            for a in result.attempts
        ],
    }


# ---------- Provenance ----------


def provenance(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    scan = ws.scan(name)
    path = scan.path(path_id)
    if path is None:
        return None
    file = ws.provenance(name)
    known: dict[EdgeRef, Provenance] = {e.ref(): e.provenance for e in file.edges} if file else {}
    rows = []
    for edge in path.edges:
        p = known.get(edge.ref())
        rows.append(
            {
                "edge": _edge_label(edge),
                "confidence": p.confidence if p else "unknown",
                "event_id": (p.event_id if p else None) or "",
                "event_name": (p.event_name if p else None) or "",
                "time": _iso(p.time) if p else None,
                "actor": (p.actor if p else None) or "",
                "source_ip": str(p.source_ip) if p and p.source_ip else "",
                "origin": (p.origin if p else None) or "",
                "drift": bool(p and p.drift),
                "reason": (p.reason if p else None)
                or ("no provenance data for this edge" if file is None else "not in the provenance file"),
                "evidence_source": (p.evidence_source if p else None) or "",
            }
        )
    dated = [(p.time, edge) for edge in path.edges if (p := known.get(edge.ref())) and p.time]
    birth, completing = max(dated, key=lambda t: t[0]) if dated else (None, None)
    return {
        "path_id": path_id,
        "available": file is not None,
        "rows": rows,
        "birth_time": _iso(birth),
        "completing_edge": _edge_label(completing) if completing else None,
        "confidence": dict(Counter(r["confidence"] for r in rows)),
        "origins": dict(Counter(r["origin"] or "unknown" for r in rows)),
        "drift": any(bool(r["drift"]) for r in rows),
    }


# ---------- Alerts and incidents ----------


def alerts(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    events = ws.events(name)
    if events is None:
        return {
            "available": False,
            "reason": f"no events/{name}.json in the workspace",
            "alerts": [],
            "paths": [],
            "sessions": [],
        }

    def run() -> dict[str, Any]:
        rules = load_rules()
        context = ws.context()
        detection = OfflineEngine(rules, context).run(events)
        client = OtxClient(SqliteOtxCache(":memory:"), fixtures=ws.otx_dir) if ws.otx_dir else None
        enriched = [client.enrich(a, events) if client else a for a in detection.alerts]
        index = PathIndex.from_graph(scan.paths, scan.graph)
        joined = correlate_all(enriched, events, index)
        after = rescore(scan.paths, [c.alert for c in joined])
        compiled = compiler.compile_rules(rules)
        tactics = tactic_map(events, compiled, context, [c.alert for c in joined])
        sessions = stitch(events, tactics=tactics, alerts=[c.alert for c in joined], index=index)
        titles = {r.id: r.title for r in rules}
        before_scores = {p.path_id: p.score for p in scan.paths}
        return {
            "available": True,
            "events": len(events),
            "alerts": [
                {
                    "time": c.alert.time.isoformat(),
                    "rule_id": c.alert.rule_id,
                    "title": titles.get(c.alert.rule_id, ""),
                    "severity": c.alert.severity.value,
                    "was": c.original_severity.value,
                    "technique": c.alert.attack_technique,
                    "actor": c.alert.actor.session_issuer or c.alert.actor.arn or c.alert.actor.type,
                    "relations": [f"{link.relation} {link.path_id or '-'}" for link in c.alert.path_links],
                    "path_completing": c.path_completing,
                    "in_progress": c.in_progress,
                    "otx_ip": c.alert.otx.ip if c.alert.otx else None,
                    "otx_pulses": c.alert.otx.pulses if c.alert.otx else None,
                    "otx_names": [str(n) for n in c.alert.otx.names] if c.alert.otx else [],
                    "otx_tags": [str(t) for t in c.alert.otx.tags] if c.alert.otx else [],
                }
                for c in sorted(joined, key=lambda c: (_rank(c.alert.severity.value), c.alert.time))
            ],
            "paths": [
                {
                    "path_id": p.path_id,
                    "before": before_scores[p.path_id],
                    "after": p.score,
                    "T": p.factors.T,
                    "O": p.factors.O,
                }
                for p in after
                if p.score != before_scores[p.path_id]
            ],
            "sessions": [
                {
                    "id": s.id,
                    "principal": s.principal,
                    "start": s.start.isoformat(),
                    "end": s.end.isoformat(),
                    "tactics": s.tactics,
                    "source_ips": s.source_ips,
                    "edges_walked": [_edge_label(e) for e in s.edges_walked],
                    "steps": [
                        {
                            "time": step.time.isoformat(),
                            "operation": f"{step.service} {step.operation}",
                            "tactic": step.tactic,
                            "source_ip": step.source_ip or "",
                            "refused": step.refused,
                            "rules": list(step.rules),
                            "edges": [_edge_label(e) for e in step.edges],
                        }
                        for step in s.steps
                    ],
                }
                for s in sessions
            ],
            "skipped": [{"rule_id": s.rule_id, "reason": s.reason} for s in detection.skipped],
            "otx_mode": client.mode if client else "off",
        }

    return ws.memo(f"alerts:{name}", run)  # type: ignore[no-any-return]


# ---------- Response ----------


def _p95(values: Sequence[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _stats(values: Sequence[float]) -> dict[str, float] | None:
    return (
        {"n": len(values), "median": statistics.median(values), "p95": _p95(values), "max": max(values)}
        if values
        else None
    )


def response(ws: Workspace) -> dict[str, Any]:
    file = ws.responses()
    if file is None:
        return {
            "available": False,
            "runs": [],
            "queue": [],
            "mttd": None,
            "mttr": None,
            "by_delivery": {},
            "slowest_step": None,
        }
    runs = file.runs
    steps: dict[str, list[float]] = {}
    for run in runs:
        for step, seconds in run.steps().items():
            steps.setdefault(step, []).append(seconds)
    slowest = max(steps.items(), key=lambda kv: statistics.median(kv[1]), default=None)
    return {
        "available": True,
        "runs": [
            {
                "run_id": r.run_id,
                "rule_id": r.rule_id,
                "severity": r.severity,
                "resource": str(r.resource),
                "action": r.action,
                "mode": r.mode,
                "status": r.status,
                "delivery": r.delivery,
                "time": r.t0.isoformat(),
                "mttd_s": r.mttd,
                "mttr_s": r.mttr,
                "undo_available": r.undo is not None and r.status in ("done", "approved"),
                "undo_patch_id": str(r.undo.get("patch_id", "")) if r.undo else "",
                "detail": str(r.detail),
            }
            for r in sorted(runs, key=lambda r: r.t0, reverse=True)
        ],
        "queue": [
            {
                "run_id": r.run_id,
                "rule_id": r.rule_id,
                "severity": r.severity,
                "action": r.action,
                "resource": str(r.resource),
                "delivery": r.delivery,
                "time": r.t0.isoformat(),
                "patch": r.patch,
                "patch_id": str(r.patch.get("patch_id", "")) if r.patch else "",
            }
            for r in runs
            if r.status == "awaiting_approval"
        ],
        "mttd": _stats([r.mttd for r in runs if r.mttd is not None]),
        "mttr": _stats([r.mttr for r in runs if r.mttr is not None]),
        "by_delivery": {
            kind: {
                "runs": len(group),
                "mttd": _stats([r.mttd for r in group if r.mttd is not None]),
                "mttr": _stats([r.mttr for r in group if r.mttr is not None]),
            }
            for kind in ("regional", "global")
            if (group := [r for r in runs if r.delivery == kind])
        },
        "slowest_step": {"step": slowest[0], "median_s": statistics.median(slowest[1])} if slowest else None,
        "counts": dict(Counter(r.status for r in runs)),
    }


# ---------- Verification ----------


def verification(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    """The verifier's result for the baseline fix to a path, with a before and after picture."""
    saved = ws.precomputed(name, path_id)
    data = saved["verification"] if saved is not None else compute_verification(ws, name, path_id)
    if data is None:
        return None
    return {**data, "bundles": [ws.bundle(b) for b in ws.bundles()]}


def compute_verification(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    """`verification` without the workspace's bundle list, computed now. `pathtrace precompute` saves it."""
    fix = compute_propose_fix(ws, name, path_id)
    result = remediation(ws, name, path_id)
    scan = ws.scan(name)
    path = scan.path(path_id)
    if fix is None or result is None or path is None:
        return None
    run = result.chosen or (result.attempts[-1] if result.attempts else None)
    removed: list[EdgeRef] = []
    diff = None
    if run is not None and run.after_graph is not None and run.patch is not None:
        verifier = ws.verifier(name)
        diff = diff_json(verifier.before_graph, run.after_graph, verifier.before_paths, run.after_paths)
        after_edges = {e.ref() for e in run.after_graph.edges}
        removed = [e.ref() for e in path.edges if e.ref() not in after_edges]
    return {
        **fix,
        "diff": diff,
        "dot_before": path_dot(path, cut=path.best_cut),
        "dot_after": path_dot(path, removed=removed),
        "removed_edges": [_edge_label(e) for e in removed],
        "removed": [[e.src, e.dst, e.type, e.key] for e in removed],
    }


def bundle_zip(ws: Workspace, name: str, path_id: str) -> bytes | None:
    """The evidence bundle for the baseline fix, zipped in memory. None when there is no verified fix."""
    saved = ws.precomputed(name, path_id)
    if saved is not None:
        folder = ws.fixes_bundle_dir(name) / str(saved.get("bundle") or "")
        if not saved.get("bundle") or not (folder / "manifest.json").is_file():
            return None
        return _zip_folder(folder)
    result = remediation(ws, name, path_id)
    if result is None or result.chosen is None:
        return None
    with tempfile.TemporaryDirectory() as folder:
        return _zip_folder(write_bundle(folder, ws.verifier(name), result.chosen))


def _zip_folder(folder: Path_) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for file in sorted(folder.iterdir()):
            archive.write(file, f"{folder.name}/{file.name}")
    return buffer.getvalue()


# ---------- Hygiene ----------


def hygiene(ws: Workspace) -> dict[str, Any]:
    file = ws.hygiene()
    if file is None:
        return {"available": False}
    spend = file.spend
    alive: list[dict[str, Any]] = [
        {
            "type": r.type,
            "id": str(r.id),
            "region": r.region,
            "monthly_cost_usd": r.monthly_cost_usd,
            "note": str(r.note),
        }
        for r in sorted(file.resources, key=lambda r: -r.monthly_cost_usd)
    ]
    return {
        "available": True,
        "checked_at": _iso(file.checked_at),
        "resources": alive,
        "billable_now_usd": round(sum(r["monthly_cost_usd"] for r in alive), 2),
        "spend": (
            {
                "month_to_date_usd": spend.month_to_date_usd,
                "budget_usd": spend.budget_usd,
                "percent": round(100 * spend.month_to_date_usd / spend.budget_usd, 1),
                "by_service": dict(sorted(spend.by_service.items(), key=lambda kv: -kv[1])),
                "over_budget": spend.month_to_date_usd > spend.budget_usd,
            }
            if spend
            else None
        ),
    }


def problems(ws: Workspace) -> list[str]:
    return [f"{name}: {why}" for name, why in sorted(ws.problems.items())]
