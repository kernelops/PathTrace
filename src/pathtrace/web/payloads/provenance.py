"""The Provenance page: for each edge of a path, the change that made it true (every `Provenance` field)."""

from collections import Counter
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.web.payloads import iso


def build(ws: Workspace, name: str, path_id: str) -> dict[str, Any] | None:
    base = views.provenance(ws, name, path_id)  # birth time, completing edge, confidence and origin counts
    if base is None:
        return None
    path = ws.scan(name).path(path_id)
    assert path is not None  # noqa: S101 - views.provenance found it
    file = ws.provenance(name)
    known = {e.ref(): e.provenance for e in file.edges} if file else {}
    rows = []
    for index, edge in enumerate(path.edges):
        p = known.get(edge.ref())
        rows.append(
            {
                "index": index,
                "edge": f"{edge.type} {edge.src} -> {edge.dst}" + (f" [{edge.key}]" if edge.key else ""),
                "src": edge.src,
                "dst": edge.dst,
                "type": edge.type,
                "key": edge.key or "",
                "known": p is not None,
                "confidence": p.confidence if p else "unknown",
                "evidence_source": p.evidence_source if p else None,
                "validated": bool(p and p.validated),
                "event_id": p.event_id if p else None,
                "event_name": p.event_name if p else None,
                "time": iso(p.time) if p else None,
                "actor": p.actor if p else None,
                "source_ip": str(p.source_ip) if p and p.source_ip else None,
                "user_agent": str(p.user_agent) if p and p.user_agent else None,
                "origin": p.origin if p else None,
                "drift": bool(p and p.drift),
                "reason": base["rows"][index]["reason"],
            }
        )
    timeline = sorted(
        (
            {
                k: r[k]
                for k in ("index", "edge", "time", "confidence", "event_name", "actor", "origin", "drift")
            }
            for r in rows
            if r["time"]
        ),
        key=lambda r: r["time"],
    )
    return {
        "scan": name,
        "path_id": path_id,
        "available": base["available"],
        "reason": None if base["available"] else f"no provenance/{name}.json in the workspace",
        "rows": rows,
        "timeline": timeline,
        "birth_time": base["birth_time"],
        "completing_edge": base["completing_edge"],
        "drift": base["drift"],
        "confidence": base["confidence"],
        "origins": base["origins"],
        "evidence_sources": dict(Counter(r["evidence_source"] or "none" for r in rows)),
        "validated": sum(r["validated"] for r in rows),
        "path_birth_time": iso(path.birth_time),
        "path_completing_event": path.completing_event.model_dump(mode="json")
        if path.completing_event
        else None,
    }
