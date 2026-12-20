"""The three mapping tables and the functions that apply them."""

from pathlib import Path

import yaml

from pathtrace.dashboard.workspace import Workspace
from pathtrace.detect.rules import load_rules
from pathtrace.mitre.coverage import coverage
from pathtrace.mitre.data import CHECK_IDS, PATH_IDS, SOURCED, load_attack, load_mappings
from pathtrace.mitre.mapping import (
    techniques_for_alert,
    techniques_for_check,
    techniques_for_path,
    techniques_for_planted,
    techniques_for_rule,
)
from pathtrace.schemas import Edge, Graph, Node
from pathtrace.schemas import Path as AttackPath

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
SHAPE = {"id", "name", "tactics", "source", "assumption", "reason", "basis"}
NO_TECHNIQUE = ["C07", "C09", "C10", "C13", "C18", "C23"]


def all_entries():
    m = load_mappings()
    for row in [*m.paths.values(), *m.escalation.values(), *m.edges, *m.checks.values()]:
        for entry in row.techniques:
            yield row, entry


def test_p1_to_p12_and_c01_to_c25_each_appear_exactly_once():
    raw_paths = yaml.safe_load((ROOT / "rules/mitre/attack_paths.yml").read_text(encoding="utf-8"))
    raw_checks = yaml.safe_load((ROOT / "rules/mitre/posture_checks.yml").read_text(encoding="utf-8"))
    assert sorted(r["id"] for r in raw_paths) == sorted(PATH_IDS)
    assert sorted(r["id"] for r in raw_checks) == sorted(CHECK_IDS)


def test_a_check_title_matches_its_posture_file():
    for check_id, row in load_mappings().checks.items():
        posture = yaml.safe_load((ROOT / "rules/posture" / f"{check_id}.yml").read_text(encoding="utf-8"))
        assert row.title == posture["title"], check_id


def test_rows_without_assumption_have_an_allowed_source():
    for row, entry in all_entries():
        if not entry.assumption:
            assert entry.source in SOURCED, f"{row.id} {entry.technique}"
        assert entry.basis.strip()


def test_assumption_rows_have_a_reason_and_say_judgement():
    seen = 0
    for row, entry in all_entries():
        if entry.assumption:
            seen += 1
            assert entry.reason and len(entry.reason) > 20, f"{row.id} {entry.technique}"
            assert entry.source == "judgement", f"{row.id} {entry.technique}"
    assert seen > 0


def test_a_row_with_no_technique_has_a_reason():
    m = load_mappings()
    empty = [r for r in [*m.paths.values(), *m.checks.values()] if not r.techniques]
    assert sorted(r.id for r in empty) == NO_TECHNIQUE
    assert all(r.reason for r in empty)


def test_every_function_returns_the_documented_shape_with_ids_in_the_dataset():
    known = load_attack().by_id
    results = [techniques_for_rule(r.id) for r in load_rules()]
    results += [techniques_for_check(c) for c in CHECK_IDS] + [techniques_for_planted(p) for p in PATH_IDS]
    for items in results:
        for item in items:
            assert set(item) == SHAPE
            assert item["id"] in known
            assert item["name"] == known[item["id"]]["name"]
    assert techniques_for_rule("PT-D99") == [] and techniques_for_check("C99") == []


def test_a_rule_gives_its_technique_first_then_its_also_list():
    items = techniques_for_rule("PT-D05")
    assert [t["id"] for t in items] == ["T1098.001", "T1136.003"]
    assert all(not t["assumption"] and t["source"] == "rule" for t in items)


def test_planted_and_check_lookups():
    assert [t["id"] for t in techniques_for_planted("P11")] == ["T1651"]
    p2 = {t["id"]: t for t in techniques_for_planted("P2")}
    assert p2["T1552.005"]["assumption"] is False and p2["T1530"]["assumption"] is True
    assert techniques_for_check("C07") == []
    assert [t["id"] for t in techniques_for_check("C16")] == ["T1552.005"]


def test_demo_vuln_paths_all_get_techniques_and_the_bucket_only_path_gets_t1530():
    scan = Workspace(DEMO).scan("vuln")
    assert scan.paths
    for path in scan.paths:
        assert techniques_for_path(path, scan.graph), path.path_id
    bucket_only = [p for p in scan.paths if len(p.edges) == 1 and p.edges[0].type == "exposes"]
    assert bucket_only
    found = {tuple(t["id"] for t in techniques_for_path(p, scan.graph)) for p in bucket_only}
    assert ("T1530",) in found


def test_escalation_edges_use_graph_yml():
    scan = Workspace(DEMO).scan("vuln")
    by_technique: dict[str, set[str]] = {}
    for path in scan.paths:
        for edge in path.edges:
            if edge.type == "can-become":
                by_technique.setdefault(edge.attrs["technique"], set()).update(
                    t["id"] for t in techniques_for_path(path, scan.graph)
                )
    assert {"T1648", "T1548.005"} <= by_technique["E3"]
    assert "T1651" in by_technique["E8"]
    assert "T1098" in by_technique["E1"]


def _graph() -> Graph:
    return Graph(
        nodes=[
            Node(id="internet", type="internet"),
            Node(id="sg:a", type="security-group"),
            Node(id="s3:b", type="bucket"),
            Node(id="role:r", type="role"),
        ],
        edges=[
            Edge(src="internet", dst="sg:a", type="reaches"),
            Edge(src="role:r", dst="s3:b", type="can-access"),
            Edge(src="role:r", dst="sg:a", type="uses"),
        ],
    )


def test_edge_matchers_look_at_the_node_types():
    graph = _graph()
    paths = [AttackPath.model_construct(path_id=str(i), edges=[e]) for i, e in enumerate(graph.edges)]
    assert [t["id"] for t in techniques_for_path(paths[0], graph)] == ["T1190"]
    assert [t["id"] for t in techniques_for_path(paths[1], graph)] == ["T1530"]
    assert techniques_for_path(paths[2], graph) == []


def test_an_alert_gives_its_own_technique_first_and_drops_unknown_ids():
    items = techniques_for_alert({"rule_id": "PT-D05", "attack_technique": "T1136.003"})
    assert [t["id"] for t in items] == ["T1136.003", "T1098.001"]
    gone = techniques_for_alert({"rule_id": "PT-D03", "attack_technique": "T1562.007"})
    assert [t["id"] for t in gone] == ["T1686.001"]


def test_coverage_lists_what_references_each_technique():
    scan = Workspace(DEMO).scan("vuln")
    report = coverage(
        runs=[{"run_id": "run-1", "rule_id": "PT-D03"}],
        alerts=[{"rule_id": "PT-D03", "attack_technique": "T1686.001", "time": None}],
        scans=[scan],
    )
    techniques = report["techniques"]
    assert set(techniques) == set(load_attack().by_id)
    t = techniques["T1686.001"]
    assert t["rules"] == ["PT-D03"] and t["runs"] == [{"run_id": "run-1", "rule_id": "PT-D03"}]
    assert t["alerts"] == [{"rule_id": "PT-D03", "time": None}]
    assert "C16" in techniques["T1552.005"]["checks"] and "P2" in techniques["T1552.005"]["planted"]
    assert any(item["scan"] == "vuln" for item in techniques["T1530"]["scan_paths"])
    gaps = report["gaps"]
    assert "T1686.001" not in gaps["no_detection_rule"] and "T1486" in gaps["no_detection_rule"]
    assert gaps["checks_without_technique"] == NO_TECHNIQUE
    assert gaps["planted_without_technique"] == []
