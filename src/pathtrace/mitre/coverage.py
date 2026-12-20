"""What the project covers, per ATT&CK technique, and what it does not.

`coverage(runs, alerts, scans)` goes through the detection rules, the planted paths, the posture checks, the
graph rules, the response runs, the alerts and the scanned paths, and lists for every technique in the dataset
what references it. Gap lists follow from that. Nothing here reads a workspace: the caller passes the objects
in.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from pathtrace.mitre.data import load_attack, load_mappings
from pathtrace.mitre.mapping import (
    _rules,
    techniques_for_alert,
    techniques_for_path,
    techniques_for_rule,
)

LISTS = ("rules", "planted", "checks", "graph", "runs", "alerts", "scan_paths")


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, Mapping) else getattr(obj, name, None)


def _iso(value: Any) -> str | None:
    return value.isoformat() if hasattr(value, "isoformat") else (str(value) if value is not None else None)


def coverage(
    runs: Iterable[Any] = (), alerts: Iterable[Any] = (), scans: Iterable[Any] = ()
) -> dict[str, Any]:
    """Per-technique lists and gap lists.

    * `runs`   response runs (objects or dicts with `run_id` and `rule_id`)
    * `alerts` alerts (an `Alert` or a dict with `rule_id`, `attack_technique`, `time`)
    * `scans`  scans (objects with `name`, `paths` and `graph`)
    """
    attack = load_attack()
    mappings = load_mappings()
    table: dict[str, dict[str, list[Any]]] = {
        t["id"]: {name: [] for name in LISTS} for t in attack.techniques
    }

    def add(technique: str, name: str, item: Any) -> None:
        if technique in table and item not in table[technique][name]:
            table[technique][name].append(item)

    for rule_id in sorted(_rules()):
        for item in techniques_for_rule(rule_id):
            add(item["id"], "rules", rule_id)
    for path_id, row in mappings.paths.items():
        for entry in row.techniques:
            add(entry.technique, "planted", path_id)
    for check_id, row in mappings.checks.items():
        for entry in row.techniques:
            add(entry.technique, "checks", check_id)
    for row in (*mappings.escalation.values(), *mappings.edges):
        for entry in row.techniques:
            add(entry.technique, "graph", row.id)

    for run in runs:
        rule_id = _field(run, "rule_id")
        for item in techniques_for_rule(rule_id) if isinstance(rule_id, str) else []:
            add(item["id"], "runs", {"run_id": _field(run, "run_id"), "rule_id": rule_id})
    for alert in alerts:
        for item in techniques_for_alert(alert)[:1]:  # the technique on the alert, not the rule's whole list
            add(
                item["id"],
                "alerts",
                {"rule_id": _field(alert, "rule_id"), "time": _iso(_field(alert, "time"))},
            )
    for scan in scans:
        for path in scan.paths:
            for item in techniques_for_path(path, scan.graph):
                add(item["id"], "scan_paths", {"scan": scan.name, "path_id": path.path_id})

    ids = [t["id"] for t in attack.techniques]
    referenced = ("rules", "planted", "checks", "graph")
    return {
        "techniques": {tid: {"id": tid, **table[tid]} for tid in ids},
        "gaps": {
            "no_detection_rule": [t for t in ids if not table[t]["rules"]],
            "no_posture_check": [t for t in ids if not table[t]["checks"]],
            "not_referenced": [t for t in ids if not any(table[t][n] for n in referenced)],
            "checks_without_technique": [c for c, row in mappings.checks.items() if not row.techniques],
            "planted_without_technique": [p for p, row in mappings.paths.items() if not row.techniques],
        },
    }
