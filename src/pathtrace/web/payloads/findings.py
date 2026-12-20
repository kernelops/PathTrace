"""The Findings page: every field of every finding, the catalogue of all 25 checks, ATT&CK tags."""

from collections import Counter
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.mitre.mapping import techniques_for_check
from pathtrace.posture.engine import load_metadata
from pathtrace.web.payloads import evidence_fields, iso


def build(ws: Workspace, name: str) -> dict[str, Any]:
    scan = ws.scan(name)
    base = views.findings(ws, name)  # sorted rows, catalogue, skipped, by_cis_area
    meta = load_metadata()
    # views.findings sorts with this key; sorting the same findings again gives the same order
    ordered = sorted(
        scan.result.findings,
        key=lambda f: (views.SEVERITIES.index(f.severity.value), f.check_id, f.resource_arn),
    )
    rows = []
    for index, (row, finding) in enumerate(zip(base["rows"], ordered, strict=True)):
        m = meta.get(finding.check_id)
        rows.append(
            {
                "id": index,
                "check_id": finding.check_id,
                "title": row["title"],
                "severity": row["severity"],
                "service": row["service"],
                "cis_area": row["cis_area"],
                "cis_ref": row["cis_ref"],
                "level": m.level if m else "",
                "note": m.note if m else None,
                "resource": row["resource"],
                "fix_hint": row["fix_hint"],
                "status": finding.status,
                "created_at": iso(finding.created_at),
                "updated_at": iso(finding.updated_at),
                **evidence_fields(finding.evidence),
                "techniques": techniques_for_check(finding.check_id),
            }
        )
    by_check = Counter(f.check_id for f in scan.result.findings)
    skipped = {s["check_id"]: s["reason"] for s in base["skipped"]}
    catalogue = []
    for entry in base["catalogue"]:
        cid = entry["check_id"]
        m = meta[cid]
        catalogue.append(
            {
                **entry,
                "service": m.service,
                "cis_ref": m.cis_ref,
                "fix_hint": m.fix_hint,
                "note": m.note,
                "findings": by_check[cid],
                "state": "skipped" if cid in skipped else "finding" if by_check[cid] else "pass",
                "skipped_reason": skipped.get(cid),
                "techniques": techniques_for_check(cid),
            }
        )
    return {
        "scan": name,
        "rows": rows,
        "catalogue": catalogue,
        "skipped": base["skipped"],
        "checks_run": base["checks_run"],
        "checks_total": len(meta),
        "by_severity": {s: sum(r["severity"] == s for r in rows) for s in views.SEVERITIES},
        "by_service": dict(Counter(r["service"] for r in rows)),
        "by_cis_area": base["by_cis_area"],
        "by_level": dict(Counter(r["level"] for r in rows)),
    }
