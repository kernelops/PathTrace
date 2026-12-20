"""Which ATT&CK techniques a rule, check, planted path, scanned path or alert stands for.

Every function returns a list of dicts, one per technique:

    {"id": "T1190", "name": "...", "tactics": [...], "source": "rule", "assumption": False,
     "reason": None, "basis": "PT-D20 maps ..."}

An id that the committed dataset does not hold is never returned. Detection rules keep their own mapping in
`rules/detections/*.yml` (`attack.technique`, `attack.also`); the other tables are in `rules/mitre/`.
"""

from collections.abc import Iterable, Mapping
from functools import cache
from typing import Any

from pathtrace.detect.rules import Rule, load_rules
from pathtrace.mitre.data import TECHNIQUE_ID, Entry, Match, load_attack, load_mappings
from pathtrace.schemas.graph import Edge, Graph
from pathtrace.schemas.path import Path


@cache
def _rules() -> dict[str, Rule]:
    return {r.id: r for r in load_rules()}


def _describe(entry: Entry) -> dict[str, Any] | None:
    tech = load_attack().by_id.get(entry.technique)
    if tech is None:
        return None
    return {
        "id": entry.technique,
        "name": tech["name"],
        "tactics": list(tech["tactics"]),
        "source": entry.source,
        "assumption": entry.assumption,
        "reason": entry.reason,
        "basis": entry.basis,
    }


def _merge(entries: Iterable[Entry]) -> list[dict[str, Any]]:
    """One item per technique, in first-seen order. A sourced entry beats an assumption for the same id."""
    chosen: dict[str, Entry] = {}
    for entry in entries:
        held = chosen.get(entry.technique)
        if held is None or (held.assumption and not entry.assumption):
            chosen[entry.technique] = entry
    return [d for d in (_describe(e) for e in chosen.values()) if d is not None]


def techniques_for_rule(rule_id: str) -> list[dict[str, Any]]:
    """A detection rule's `attack.technique`, then its `attack.also`."""
    rule = _rules().get(rule_id)
    if rule is None:
        return []
    entries = [
        Entry(
            technique=rule.attack.technique,
            source="rule",
            assumption=False,
            basis=f"{rule.id} attack.technique ({rule.attack.tactic})",
        ),
        *(
            Entry(technique=t, source="rule", assumption=False, basis=f"{rule.id} attack.also")
            for t in rule.attack.also
        ),
    ]
    return _merge(entries)


def techniques_for_check(check_id: str) -> list[dict[str, Any]]:
    row = load_mappings().checks.get(check_id)
    return _merge(row.techniques) if row else []


def techniques_for_planted(path_id: str) -> list[dict[str, Any]]:
    row = load_mappings().paths.get(path_id)
    return _merge(row.techniques) if row else []


def techniques_for_escalation(rule_id: str) -> list[dict[str, Any]]:
    row = load_mappings().escalation.get(rule_id)
    return _merge(row.techniques) if row else []


def _matches(match: Match, edge: Edge, types: Mapping[str, str]) -> bool:
    if edge.type not in match.edge_type:
        return False
    if match.src_type and types.get(edge.src) not in match.src_type:
        return False
    if match.dst_type and types.get(edge.dst) not in match.dst_type:
        return False
    return all(edge.attrs.get(key) == value for key, value in match.attrs.items())


def techniques_for_edge(edge: Edge, graph: Graph | Mapping[str, str]) -> list[dict[str, Any]]:
    """The techniques one edge stands for: its escalation rule (a `can-become` edge) and the edge matchers."""
    types = graph if isinstance(graph, Mapping) else {n.id: n.type for n in graph.nodes}
    mappings = load_mappings()
    entries: list[Entry] = []
    escalation = mappings.escalation.get(str(edge.attrs.get("technique", "")))
    if edge.type == "can-become" and escalation:
        entries += escalation.techniques
    for row in mappings.edges:
        if row.match and _matches(row.match, edge, types):
            entries += row.techniques
    return _merge(entries)


def techniques_for_path(path: Path, graph: Graph) -> list[dict[str, Any]]:
    """The techniques of a scanned path: the union over its edges, in the order they first appear."""
    types = {n.id: n.type for n in graph.nodes}
    merged: dict[str, dict[str, Any]] = {}
    for edge in path.edges:
        for item in techniques_for_edge(edge, types):
            held = merged.get(item["id"])
            if held is None or (held["assumption"] and not item["assumption"]):
                merged[item["id"]] = item
    return list(merged.values())


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, Mapping) else getattr(obj, name, None)


def techniques_for_alert(alert: Any) -> list[dict[str, Any]]:
    """The technique stamped on the alert, then the rest of its rule's techniques.

    `alert` is an `Alert` or a dict with `attack_technique` and `rule_id`. A technique the dataset does not
    hold (an old alert that names a revoked id) is left out.
    """
    own = _field(alert, "attack_technique")
    entries = (
        [Entry(technique=own, source="rule", assumption=False, basis="the technique on the alert")]
        if isinstance(own, str) and TECHNIQUE_ID.match(own)
        else []
    )
    rule_id = _field(alert, "rule_id")
    for item in techniques_for_rule(rule_id) if isinstance(rule_id, str) else []:
        entries.append(
            Entry(technique=item["id"], source="rule", assumption=False, basis=item["basis"]),
        )
    return _merge(entries)
