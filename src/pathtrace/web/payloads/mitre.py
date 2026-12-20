"""The MITRE ATT&CK page: the matrix, per-technique coverage and evidence, gaps, and every mapping row.

The ATT&CK subset and the mapping tables come from `pathtrace.mitre` (committed under `rules/mitre/`).
Coverage is computed for one scan: its attack paths, its alerts when `events/<scan>.json` exists, and the
workspace's response runs.
"""

from functools import cache
from pathlib import Path
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import REPO, Workspace
from pathtrace.detect.rules import load_rules
from pathtrace.mitre.coverage import coverage
from pathtrace.mitre.data import Entry, Row, load_attack, load_mappings
from pathtrace.mitre.mapping import techniques_for_rule
from pathtrace.posture.engine import load_metadata
from pathtrace.respond.actions import ACTIONS
from pathtrace.web.payloads.auto_response import rule_behaviour

# The markers on a matrix cell, in the order the page shows them.
SOURCES = ("rules", "response", "planted", "checks", "graph", "runs", "alerts")
TABLE_FILES = {
    "planted": "rules/mitre/attack_paths.yml",
    "checks": "rules/mitre/posture_checks.yml",
    "escalation": "rules/mitre/graph.yml",
    "edges": "rules/mitre/graph.yml",
}


@cache
def _entries() -> dict[str, list[dict[str, Any]]]:
    """Every mapping-table entry per technique id: which table and row, and why."""
    mappings = load_mappings()
    tables: list[tuple[str, str, Row]] = [
        *(("planted", "planted", r) for r in mappings.paths.values()),
        *(("checks", "checks", r) for r in mappings.checks.values()),
        *(("graph", "escalation", r) for r in mappings.escalation.values()),
        *(("graph", "edges", r) for r in mappings.edges),
    ]
    out: dict[str, list[dict[str, Any]]] = {}
    for source, table, row in tables:
        for entry in row.techniques:
            out.setdefault(entry.technique, []).append(_entry(source, table, row, entry))
    return out


def _entry(source: str, table: str, row: Row, entry: Entry) -> dict[str, Any]:
    return {
        "source": source,
        "table": table,
        "id": row.id,
        "title": row.title,
        "technique": entry.technique,
        "evidence_kind": entry.source,
        "basis": entry.basis,
        "assumption": entry.assumption,
        "reason": entry.reason,
        "file": TABLE_FILES[table],
    }


@cache
def _response_rules() -> dict[str, list[str]]:
    """Technique id to the detection rules that have a remediation Lambda behind them."""
    out: dict[str, list[str]] = {}
    for rule in load_rules():
        if rule.response.action in ACTIONS and rule.response.mode != "notify":
            for item in techniques_for_rule(rule.id):
                out.setdefault(item["id"], []).append(rule.id)
    return out


def _alerts(ws: Workspace, scan_name: str | None) -> list[dict[str, Any]]:
    if not scan_name:
        return []
    data = views.alerts(ws, scan_name)
    return [
        {"rule_id": a["rule_id"], "attack_technique": a["technique"], "time": a["time"]}
        for a in (data["alerts"] if data.get("available") else [])
    ]


def coverage_for(ws: Workspace, scan_name: str | None) -> dict[str, Any]:
    """`pathtrace.mitre.coverage.coverage` over the workspace's runs and one scan. Computed once."""

    def make() -> dict[str, Any]:
        file = ws.responses()
        scans = [ws.scan(scan_name)] if scan_name else []
        return coverage(file.runs if file else [], _alerts(ws, scan_name), scans)

    return ws.memo(f"mitre-coverage:{scan_name}", make)  # type: ignore[no-any-return]


def _sources(tid: str, cov: dict[str, Any]) -> list[str]:
    held = {**cov, "response": _response_rules().get(tid, [])}
    return [s for s in SOURCES if held.get(s)]


def summary(ws: Workspace, scan_name: str | None) -> dict[str, Any]:
    """The few numbers the Overview shows."""
    attack = load_attack()
    table = coverage_for(ws, scan_name)["techniques"]
    iaas = [t["id"] for t in attack.techniques if "IaaS" in t["platforms"]]
    covered = [t for t in iaas if _sources(t, table[t])]
    return {
        "version": attack.source.get("version"),
        "techniques": len(iaas),
        "covered": len(covered),
        "not_covered": len(iaas) - len(covered),
        "percent": round(100 * len(covered) / len(iaas), 1) if iaas else 0.0,
        "with_detection_rule": sum(bool(table[t]["rules"]) for t in iaas),
    }


def build(ws: Workspace, scan_name: str | None) -> dict[str, Any]:
    attack = load_attack()
    cov = coverage_for(ws, scan_name)
    entries = _entries()
    techniques = []
    for t in attack.techniques:
        tid = t["id"]
        c = cov["techniques"][tid]
        held = {**c, "response": _response_rules().get(tid, [])}
        sources = _sources(tid, c)
        mapped = entries.get(tid, [])
        techniques.append(
            {
                "id": tid,
                "name": t["name"],
                "tactics": t["tactics"],
                "parent": t["parent"],
                "platforms": t["platforms"],
                "in_iaas": "IaaS" in t["platforms"],
                "url": t["url"],
                "description": t["description"],
                "sources": sources,
                "covered": bool(sources),
                "assumption_only": bool(sources) and not c["rules"] and all(e["assumption"] for e in mapped),
                "counts": {name: len(held[name]) for name in (*SOURCES, "scan_paths")},
                "coverage": {name: held[name] for name in (*SOURCES, "scan_paths")},
            }
        )
    by_id = {t["id"]: t for t in techniques}
    tactics, matrix = [], []
    for tactic in attack.tactics:
        short = tactic["shortname"]
        members = [t for t in techniques if short in t["tactics"]]
        tops = [t for t in members if t["parent"] is None]
        columns = [
            {"id": t["id"], "children": [c["id"] for c in members if c["parent"] == t["id"]]} for t in tops
        ]
        iaas = [t for t in members if t["in_iaas"]]
        covered = [t for t in iaas if t["covered"]]
        tactics.append(
            {
                **tactic,
                "techniques": len(tops),
                "sub_techniques": len(members) - len(tops),
                "total": len(members),
                "iaas": len(iaas),
                "covered": len(covered),
                "percent": round(100 * len(covered) / len(iaas), 1) if iaas else 0.0,
                "empty": not members,
            }
        )
        matrix.append({"tactic": short, "techniques": columns})
    iaas_ids = [t["id"] for t in techniques if t["in_iaas"]]
    by_source = {s: sum(s in by_id[i]["sources"] for i in iaas_ids) for s in SOURCES}
    gaps = {
        **cov["gaps"],
        "no_source": [i for i in iaas_ids if not by_id[i]["covered"]],
    }
    mappings = load_mappings()
    rows = [
        *mappings.paths.values(),
        *mappings.escalation.values(),
        *mappings.edges,
        *mappings.checks.values(),
    ]
    return {
        "scan": scan_name,
        "source": attack.source,
        "tactics": tactics,
        "empty_tactics": [t for t in tactics if t["empty"]],
        "matrix": matrix,
        "techniques": techniques,
        "gaps": gaps,
        "totals": {
            "techniques": len(techniques),
            "iaas": len(iaas_ids),
            "top_level": sum(t["parent"] is None for t in techniques),
            "sub_techniques": sum(t["parent"] is not None for t in techniques),
            "covered": sum(by_id[i]["covered"] for i in iaas_ids),
            "assumption_only": sum(by_id[i]["assumption_only"] for i in iaas_ids),
            "by_source": by_source,
            "detection_rules": len(load_rules()),
            "mapping_rows": len(rows),
            "mapping_entries": sum(len(r.techniques) for r in rows),
            "assumption_entries": sum(e.assumption for r in rows for e in r.techniques),
        },
        "sources": list(SOURCES),
    }


def detail(ws: Workspace, scan_name: str | None, tid: str) -> dict[str, Any] | None:
    attack = load_attack()
    t = attack.by_id.get(tid)
    if t is None:
        return None
    cov = coverage_for(ws, scan_name)["techniques"][tid]
    rules = {r.id: r for r in load_rules()}
    meta = load_metadata()
    entries = _entries().get(tid, [])
    scan = ws.scan(scan_name) if scan_name else None
    runs = {r.run_id: r for r in (ws.responses().runs if ws.responses() else [])}

    def rule_item(rule_id: str) -> dict[str, Any]:
        rule = rules[rule_id]
        role = "technique" if rule.attack.technique == tid else "also"
        behaviour = rule_behaviour(rule.response.action, rule.response.mode, rule.severity.value)
        return {
            "id": rule_id,
            "title": rule.title,
            "severity": rule.severity.value,
            "tactic": rule.attack.tactic,
            "role": role,
            "action": rule.response.action,
            "mode": rule.response.mode,
            "effective_mode": behaviour["effective_mode"],
            "delivery": rule.delivery,
            "basis": f"{rule_id} attack.{role}",
            "file": f"rules/detections/{rule_id}.yml",
        }

    def planted_item(e: dict[str, Any]) -> dict[str, Any]:
        script = Path("attacks") / f"{e['id']}.sh"
        return {**e, "script": str(script) if (REPO / script).is_file() else None}

    def check_item(e: dict[str, Any]) -> dict[str, Any]:
        m = meta.get(e["id"])
        return {
            **e,
            "severity": m.severity.value if m else None,
            "service": m.service if m else None,
            "check_title": m.title if m else None,
        }

    def path_item(item: dict[str, Any]) -> dict[str, Any]:
        path = scan.path(item["path_id"]) if scan else None
        return {
            **item,
            "score": path.score if path else None,
            "band": views.band(path.score).value if path else None,
            "route": f"{views.short_name(path.entry)} → {views.short_name(path.target)}" if path else None,
        }

    def run_item(item: dict[str, Any]) -> dict[str, Any]:
        run = runs.get(item["run_id"])
        return {
            **item,
            "status": run.status if run else None,
            "action": run.action if run else None,
            "time": run.t0.isoformat() if run else None,
        }

    return {
        "scan": scan_name,
        "id": tid,
        "name": t["name"],
        "tactics": [{"shortname": s, "name": attack.tactic_names.get(s, s)} for s in t["tactics"]],
        "parent": t["parent"],
        "children": [c["id"] for c in attack.techniques if c["parent"] == tid],
        "platforms": t["platforms"],
        "in_iaas": "IaaS" in t["platforms"],
        "url": t["url"],
        "description": t["description"],
        "sources": _sources(tid, cov),
        "rules": [rule_item(r) for r in cov["rules"]],
        "response_rules": _response_rules().get(tid, []),
        "planted": [planted_item(e) for e in entries if e["source"] == "planted"],
        "checks": [check_item(e) for e in entries if e["source"] == "checks"],
        "graph": [e for e in entries if e["source"] == "graph"],
        "runs": [run_item(i) for i in cov["runs"]],
        "alerts": cov["alerts"],
        "scan_paths": [path_item(i) for i in cov["scan_paths"]],
    }


def sources() -> dict[str, Any]:
    """The dataset's own source record and every mapping row, with its source, basis and assumption flag."""
    attack = load_attack()
    names = attack.by_id
    rows: list[dict[str, Any]] = []
    for entries in _entries().values():
        for e in entries:
            rows.append({**e, "technique_name": names[e["technique"]]["name"]})
    for rule in load_rules():
        for item in techniques_for_rule(rule.id):
            rows.append(
                {
                    "source": "rules",
                    "table": "detections",
                    "id": rule.id,
                    "title": rule.title,
                    "technique": item["id"],
                    "technique_name": item["name"],
                    "evidence_kind": "rule",
                    "basis": item["basis"],
                    "assumption": False,
                    "reason": None,
                    "file": f"rules/detections/{rule.id}.yml",
                }
            )
    mappings = load_mappings()
    empty = [
        {"table": table, "id": r.id, "title": r.title, "reason": r.reason}
        for table, group in (("planted", mappings.paths), ("checks", mappings.checks))
        for r in group.values()
        if not r.techniques
    ]
    return {
        "source": attack.source,
        "files": {
            "dataset": "rules/mitre/attack-iaas.json",
            "tables": sorted(set(TABLE_FILES.values())),
            "detections": "rules/detections/*.yml",
        },
        "rows": rows,
        "no_technique": empty,
        "counts": {
            "rows": len(rows),
            "assumptions": sum(r["assumption"] for r in rows),
            "sourced": sum(not r["assumption"] for r in rows),
        },
    }
