"""The Overview page: counts, trends across scans, top paths, hygiene and the ATT&CK summary."""

from collections import Counter
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.paths.score import band
from pathtrace.web.payloads import findings, histogram, kind_of, mitre, paths


def _runs(ws: Workspace) -> dict[str, Any]:
    file = ws.responses()
    runs = file.runs if file else []
    return {
        "available": file is not None,
        "total": len(runs),
        "by_status": dict(Counter(r.status for r in runs)),
        "by_mode": dict(Counter(r.mode for r in runs)),
        "by_delivery": dict(Counter(r.delivery for r in runs)),
        "awaiting_approval": sum(r.status == "awaiting_approval" for r in runs),
    }


def build(ws: Workspace, name: str) -> dict[str, Any]:
    base = views.overview(ws, name)
    scan = ws.scan(name)
    types = {n.id: n.type for n in scan.graph.nodes}
    found = findings.build(ws, name)
    ranked = paths.rows(ws, name)["rows"][:10]
    top = [
        {
            **{
                k: r[k]
                for k in (
                    "path_id",
                    "rank",
                    "score",
                    "band",
                    "route",
                    "hops",
                    "conditional",
                    "entry",
                    "target",
                )
            },
            "entry_kind": kind_of(types.get(r["entry"], "")),
            "target_kind": kind_of(types.get(r["target"], "")),
            "techniques": r["techniques"],
        }
        for r in ranked
    ]
    all_bands = Counter(band(p.score).value for p in scan.paths)
    return {
        **{k: v for k, v in base.items() if k != "top_paths"},
        "top_paths": top,
        "checks_total": found["checks_total"],
        "findings_by_service": found["by_service"],
        "findings_by_cis_area": found["by_cis_area"],
        "findings_by_level": found["by_level"],
        "paths_by_band_all": {s: all_bands.get(s, 0) for s in views.SEVERITIES},
        "score_histogram": histogram(p.score for p in scan.paths),
        "top_score": max((p.score for p in scan.paths), default=0.0),
        "nodes": len(scan.graph.nodes),
        "edges": len(scan.graph.edges),
        "hygiene": views.hygiene(ws),
        "runs": _runs(ws),
        "mitre": mitre.summary(ws, name),
        "problems": views.problems(ws),
    }
