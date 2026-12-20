"""The payload builders, against the demo workspace. Counts are compared with `dashboard.views`."""

import json
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from pathtrace.dashboard import views  # noqa: E402
from pathtrace.detect.rules import load_rules  # noqa: E402
from pathtrace.mitre.data import load_attack  # noqa: E402
from pathtrace.mitre.mapping import techniques_for_rule  # noqa: E402
from pathtrace.respond.actions import ACTIONS, MANUAL  # noqa: E402
from pathtrace.web import payloads  # noqa: E402
from pathtrace.web.payloads import (  # noqa: E402
    alerts,
    auto_response,
    findings,
    mitre,
    overview,
    paths,
    provenance,
    response,
    verification,
)

from .conftest import SCAN, SSH_PATH  # noqa: E402


@pytest.fixture
def ws(demo_app):
    return demo_app.state.ctx.ws


@pytest.fixture
def gate(demo_app):
    return demo_app.state.ctx.approvals


def strict(payload: Any) -> str:
    """Strict JSON with no `default`: a type the encoder would have to guess at fails here."""
    return json.dumps(payload, allow_nan=False)


def test_every_payload_is_strict_json(ws, gate):
    for payload in (
        overview.build(ws, SCAN),
        findings.build(ws, SCAN),
        alerts.build(ws, SCAN),
        paths.rows(ws, SCAN),
        paths.detail(ws, SCAN, SSH_PATH),
        paths.merged_graph(ws, SCAN),
        paths.account_graph(ws, SCAN),
        provenance.build(ws, SCAN, SSH_PATH),
        verification.build(ws, SCAN, SSH_PATH),
        response.build(ws, gate, None),
        auto_response.build(ws, gate),
        mitre.build(ws, SCAN),
        mitre.detail(ws, SCAN, "T1190"),
        mitre.sources(),
    ):
        assert strict(payload)


def test_findings_match_the_views(ws):
    base = views.findings(ws, SCAN)
    data = findings.build(ws, SCAN)
    assert len(data["rows"]) == len(base["rows"]) == 16
    assert [r["check_id"] for r in data["rows"]] == [r["check_id"] for r in base["rows"]]
    assert [r["resource"] for r in data["rows"]] == [r["resource"] for r in base["rows"]]
    assert len(data["catalogue"]) == 25 and data["checks_total"] == 25
    assert sum(c["findings"] for c in data["catalogue"]) == 16
    row = data["rows"][0]
    for key in (
        "check_id title severity service cis_area cis_ref level resource fix_hint status created_at "
        "updated_at evidence evidence_bytes evidence_truncated techniques"
    ).split():
        assert key in row
    assert data["by_severity"] == {"critical": 2, "high": 9, "medium": 4, "low": 1}


def test_a_check_with_no_honest_technique_has_none(ws):
    data = findings.build(ws, SCAN)
    by_id = {c["check_id"]: c for c in data["catalogue"]}
    assert by_id["C07"]["techniques"] == []
    assert any(t["id"] == "T1530" for t in by_id["C05"]["techniques"])


def test_evidence_is_capped_with_a_flag():
    small = payloads.evidence_fields({"a": 1})
    assert small == {"evidence": {"a": 1}, "evidence_bytes": 8, "evidence_truncated": False}
    big = payloads.evidence_fields({"blob": "x" * 30_000})
    assert big["evidence"] is None and big["evidence_truncated"] is True
    assert len(big["evidence_preview"]) == payloads.EVIDENCE_LIMIT and big["evidence_bytes"] > 30_000


def test_planted_tags_are_split_on_the_dot():
    assert payloads.planted_tags("P1.P2.P11") == ["P1", "P2", "P11"]
    assert payloads.planted_tags("P1") == ["P1"]
    assert payloads.planted_tags(None) == [] and payloads.planted_tags("") == []


def test_stats_and_histogram():
    assert payloads.stats([]) is None
    s = payloads.stats([1.0, 2.0, 3.0, 4.0])
    assert s == {"n": 4, "mean": 2.5, "median": 2.5, "p95": 4.0, "min": 1.0, "max": 4.0}
    ten = payloads.stats([float(i) for i in range(1, 11)])
    assert ten is not None and ten["p95"] == 10.0  # nearest rank: with ten runs the 95th is the slowest
    bins = payloads.histogram([0, 5, 10, 99.9, 100])
    assert len(bins) == 10 and bins[0]["count"] == 2 and bins[1]["count"] == 1 and bins[9]["count"] == 2


def test_path_rows_match_the_views(ws):
    base = views.attack_paths(ws, SCAN)
    data = paths.rows(ws, SCAN)
    assert len(data["rows"]) == len(base["rows"]) == 24
    assert [r["path_id"] for r in data["rows"]] == [r["path_id"] for r in base["rows"]]
    assert [r["score"] for r in data["rows"]] == [r["score"] for r in base["rows"]]
    assert sum(data["by_band"].values()) == 24 and sum(b["count"] for b in data["histogram"]) == 24
    ssh = next(r for r in data["rows"] if r["path_id"] == SSH_PATH)
    assert ssh["planted"] and all("." not in tag for tag in ssh["planted"])
    assert ssh["techniques"] and ssh["cheapest_fix_edges"] and ssh["entry_kind"] == "entry"
    assert {"E", "I", "A", "T", "O"} <= set(ssh)


def test_a_path_in_full(ws):
    data = paths.detail(ws, SCAN, SSH_PATH)
    assert data is not None and data["hops"] == len(data["edges"]) == len(data["chain"]["edges"])
    assert [n["id"] for n in data["nodes"]][0] == data["entry"] and data["nodes"][-1]["role"] == "target"
    edge = data["edges"][0]
    for key in "src dst type key attrs conditional evidence planted_tags techniques in_cheapest_cut".split():
        assert key in edge
    assert any(e["in_cheapest_cut"] for e in data["edges"])
    assert [s["label"] for s in data["score_steps"]][0].startswith("E ")
    assert data["score_steps"][-1]["running"] == data["score"]
    assert paths.detail(ws, SCAN, "path-none") is None


def test_the_merged_graph_has_what_the_views_have(ws):
    base = views.attack_graph(ws, SCAN)
    data = paths.merged_graph(ws, SCAN)
    assert len(data["nodes"]) == len(base["nodes"]) and len(data["edges"]) == len(base["edges"])
    assert data["counts"]["paths"] == len(base["paths"]) == 24
    ids = {n["id"] for n in data["nodes"]}
    assert all(e["src"] in ids and e["dst"] in ids for e in data["edges"])
    assert all(n["path_ids"] and "type" in n and "attrs" in n for n in data["nodes"])
    assert all("attrs" in e and "techniques" in e for e in data["edges"])


def test_the_account_graph_is_the_whole_graph(ws):
    scan = ws.scan(SCAN)
    data = paths.account_graph(ws, SCAN)
    assert len(data["nodes"]) == len(scan.graph.nodes) and len(data["edges"]) == len(scan.graph.edges)
    assert data["counts"]["edge_types"]["can-become"] >= 1
    assert sum(data["counts"]["edge_types"].values()) == len(data["edges"])
    assert any(e["path_ids"] for e in data["edges"])
    assert {e["status"] for e in data["edges"]} <= {"cut", "conditional", "normal"}
    ids = {n["id"] for n in data["nodes"]}
    assert all(e["src"] in ids and e["dst"] in ids for e in data["edges"])


def test_provenance_has_every_field(ws):
    data = provenance.build(ws, SCAN, SSH_PATH)
    assert data is not None and data["available"] and len(data["rows"]) >= 1
    for key in (
        "confidence evidence_source validated event_id event_name time actor source_ip user_agent "
        "origin drift reason"
    ).split():
        assert key in data["rows"][0]
    assert data["timeline"] and data["birth_time"] and data["completing_edge"]
    assert provenance.build(ws, SCAN, "path-none") is None


def test_a_scan_without_provenance_says_so(ws):
    other = next(n for n in ws.names() if n != SCAN)
    path_id = ws.scan(other).paths[0].path_id if ws.scan(other).paths else None
    if path_id:  # clean has no paths: nothing to look up
        data = provenance.build(ws, other, path_id)
        assert data is not None and not data["available"] and data["reason"]


def test_verification_has_seven_cards_and_two_graphs(ws):
    data = verification.build(ws, SCAN, SSH_PATH)
    assert data is not None
    assert [c["id"] for c in data["checks"]] == [f"V{i}" for i in range(7)]
    assert data["summary"]["checks_passed"] >= 5 and data["summary"]["verified"] is True
    assert data["patch_ops"] and "dot_before" not in data
    removed = [e for e in data["after"]["edges"] if e["status"] == "removed"]
    assert len(removed) == data["summary"]["edges_removed"] >= 1
    assert len(data["before"]["edges"]) == len(data["after"]["edges"])
    assert data["not_run_offline"] == ["V6"] and "V6" in data["offline_note"]


def test_alerts_carry_techniques_and_lanes(ws):
    data = alerts.build(ws, SCAN)
    assert data["available"] and data["alerts"] and data["sessions"]
    assert all(a["techniques"] and a["techniques"][0]["id"] == a["technique"] for a in data["alerts"])
    assert [t["shortname"] for t in data["tactic_lanes"]][:3] == [
        "reconnaissance",
        "resource-development",
        "initial-access",
    ]
    clean = alerts.build(ws, "clean")
    assert clean["available"] is False and clean["alerts"] == [] and "events/clean.json" in clean["reason"]


def test_overview_adds_what_the_page_needs(ws):
    data = overview.build(ws, SCAN)
    assert data["findings"] == 16 and data["paths"] == 24
    assert len(data["top_paths"]) == 10 and data["top_paths"][0]["techniques"]
    assert data["hygiene"]["available"] and data["runs"]["total"] == 7
    assert data["mitre"]["version"] == "20.1" and data["mitre"]["techniques"] == 104
    assert sum(b["count"] for b in data["score_histogram"]) == 24
    assert len(data["trend"]) == 3


def test_response_rows_have_every_run_field(ws, gate):
    data = response.build(ws, gate, None)
    assert len(data["runs"]) == 7 and data["available"]
    row = next(r for r in data["runs"] if r["run_id"] == "run-2")
    for key in (
        "run_id rule_id title severity resource action mode status delivery t0 t1 t2 t3 t4 mttd_s mttr_s "
        "patch undo detail can_approve can_deny undo_available approve_prompt techniques"
    ).split():
        assert key in row
    assert row["can_approve"] and row["approve_prompt"] == "Type pt-86003668-01 to confirm"
    assert [r["run_id"] for r in data["queue"]] == ["run-2"]
    assert [r["run_id"] for r in data["undoable"]] == ["run-4"]
    assert data["counts"]["awaiting_approval"] == 1 and set(data["by_mode"]) == {"auto", "human"}
    assert data["mttd"]["n"] == 7 and data["mttr"]["n"] == 3


def test_a_click_overrides_the_files_status(ws, gate):
    gate.status["run-2"] = "denied"
    data = response.build(ws, gate, None)
    row = next(r for r in data["runs"] if r["run_id"] == "run-2")
    assert row["status"] == "denied" and row["file_status"] == "awaiting_approval" and not row["can_approve"]
    assert data["queue"] == []


def test_auto_response_has_every_part_of_the_plane(ws, gate):
    data = auto_response.build(ws, gate)
    asl = auto_response._asl()
    states = [n for n in data["pipeline"]["nodes"] if n["group"] == "state"]
    assert [n["id"] for n in states] == list(asl["States"])
    assert [n["id"] for n in data["pipeline"]["nodes"] if n["group"] == "front"] == [
        "EventBridge",
        "IngestQueue",
        "IngestFn",
        "PollFn",
    ]
    ids = {n["id"] for n in data["pipeline"]["nodes"]}
    assert all(e["src"] in ids and e["dst"] in ids for e in data["pipeline"]["edges"])
    assert len(data["rules"]) == 20 and len(data["lambdas"]) == 10 and len(data["runs"]) == 7
    assert {r["id"] for r in data["rules"]} == {r.id for r in load_rules()}
    assert all(lam["handler"] and lam["timeout_s"] for lam in data["lambdas"])
    assert {lam["action"] for lam in data["lambdas"]} == set(ACTIONS)


def test_a_rule_whose_action_is_manual_only_records(ws, gate):
    rules = {r["id"]: r for r in auto_response.build(ws, gate)["rules"]}
    for rule in load_rules():
        row = rules[rule.id]
        manual = rule.response.action in MANUAL or rule.response.action not in ACTIONS
        assert (row["effective_mode"] == "record") == (manual or rule.response.mode == "notify"), rule.id
    for rid in ("PT-D02", "PT-D07", "PT-D08", "PT-D13", "PT-D16", "PT-D19", "PT-D20"):
        assert rules[rid]["effective_mode"] == "record" and rules[rid]["declared_mode"] == "human"
    assert rules["PT-D03"]["effective_mode"] == "auto" and rules["PT-D05"]["effective_mode"] == "human"
    assert rules["PT-D03"]["techniques"] == techniques_for_rule("PT-D03")


def test_only_the_timed_nodes_carry_their_own_statistics(ws, gate):
    nodes = {n["id"]: n for n in auto_response.build(ws, gate)["pipeline"]["nodes"]}
    timed = sorted(i for i, n in nodes.items() if n["timed"])
    assert timed == ["EventBridge", "IngestFn", "PollFn", "VerifyAction"]
    for state in ("CheckKillSwitch", "Decide", "RequestApproval", "Remediate_revoke_sg_rule"):
        assert nodes[state]["timed"] is False and nodes[state]["within"]["interval"] == "acted"
    assert (
        nodes["EventBridge"]["timing"][0]["stats"]["n"] == 5
        and nodes["PollFn"]["timing"][0]["stats"]["n"] == 2
    )
    assert nodes["VerifyAction"]["timing"][0]["stats"]["n"] == 3
    assert nodes["Done"]["timed"] is False and nodes["Done"]["within"] is None


def test_each_run_has_a_state_path_marked_as_inferred(ws, gate):
    data = auto_response.build(ws, gate)
    states = set(auto_response._asl()["States"])
    runs = {r["run_id"]: r for r in data["runs"]}
    for run in runs.values():
        assert run["state_path_basis"] == "inferred from status"
        assert set(run["state_path"]) <= states
        assert [i["name"] for i in run["intervals"]] == ["received", "alerted", "acted", "verified"]
    assert runs["run-0"]["state_path"][-4:] == ["Remediate_revoke_sg_rule", "VerifyAction", "Notify", "Done"]
    assert runs["run-2"]["state_path"][-1] == "RequestApproval"
    assert runs["run-3"]["state_path"][-2:] == ["RecordDenied", "Done"]
    assert runs["run-5"]["state_path"][-2:] == ["NotifyFailure", "Failed"]
    assert runs["run-0"]["mttd_s"] == pytest.approx(3.2) and runs["run-0"]["mttr_s"] == pytest.approx(14.0)
    assert runs["run-4"]["before_state"] == [] or isinstance(runs["run-4"]["before_state"], list)
    assert runs["run-0"]["intended_after"] == ACTIONS["revoke_sg_rule"].summary
    assert runs["run-0"]["verification"]["checked"] and not runs["run-5"]["verification"]["checked"]


def test_the_waterfall_adds_up(ws, gate):
    timing = auto_response.build(ws, gate)["timing"]
    steps = timing["waterfall_median"]
    assert [s["name"] for s in steps] == ["received", "alerted", "acted", "verified"]
    assert steps[1]["offset_s"] == pytest.approx(steps[0]["seconds"])
    assert steps[3]["offset_s"] == pytest.approx(sum(s["seconds"] for s in steps[:3]))
    assert timing["slowest_interval"]["name"] in {s["name"] for s in steps}


def test_the_safeguards_come_from_the_settings(ws, gate):
    data = auto_response.build(ws, gate)["safeguards"]
    by_id = {s["id"]: s for s in data["items"]}
    assert by_id["cooldown"]["value"] == "600 s" and by_id["action_cap"]["value"] == "10 per hour"
    assert by_id["min_severity"]["value"] == "medium" and by_id["approval"]["value"] == "900 s"
    assert (
        "pathtrace:scope" in by_id["scope"]["value"]
        and by_id["kill_switch"]["value"] == "/pathtrace/response/enabled"
    )


def test_mitre_lists_the_whole_dataset_and_marks_the_rule_techniques(ws):
    data = mitre.build(ws, SCAN)
    attack = load_attack()
    assert len(data["techniques"]) == len(attack.techniques) >= 104
    by_id = {t["id"]: t for t in data["techniques"]}
    assert set(by_id) == set(attack.by_id)
    assert data["totals"]["iaas"] == 104 and len(data["tactics"]) == 15
    rule_techniques = {i["id"] for r in load_rules() for i in techniques_for_rule(r.id)}
    assert len(rule_techniques) >= 15
    assert all("rules" in by_id[t]["sources"] and by_id[t]["covered"] for t in rule_techniques)
    columns = {c["id"] for col in data["matrix"] for c in col["techniques"]}
    assert columns <= set(by_id) and all(by_id[c]["parent"] is None for c in columns)
    assert data["gaps"]["no_source"] and set(data["gaps"]["no_source"]).isdisjoint(rule_techniques)
    assert {t["shortname"] for t in data["empty_tactics"]} == {
        "reconnaissance",
        "resource-development",
        "command-and-control",
    }
    assert by_id["T1190"]["counts"]["scan_paths"] >= 1  # the vuln scan has paths that carry it


def test_a_technique_in_detail(ws):
    data = mitre.detail(ws, SCAN, "T1190")
    assert (
        data is not None
        and data["name"]
        and data["description"]
        and data["url"].startswith("https://attack.mitre.org/")
    )
    assert data["planted"] and data["scan_paths"] and all(p["file"] for p in data["planted"])
    assert all(p["score"] is not None for p in data["scan_paths"])
    rules = mitre.detail(ws, SCAN, "T1685.002")
    assert (
        rules is not None and rules["rules"] and rules["rules"][0]["file"].startswith("rules/detections/PT-D")
    )
    assert mitre.detail(ws, SCAN, "T9999") is None


def test_every_mapping_row_is_listed_with_its_source(ws):
    data = mitre.sources()
    assert data["source"]["version"] == "20.1" and data["source"]["sha256"] and data["source"]["copyright"]
    assert data["counts"]["rows"] == len(data["rows"]) > 58
    assert all(r["source"] and r["basis"] and r["technique_name"] for r in data["rows"])
    assert all(r["reason"] for r in data["rows"] if r["assumption"])
    assert {r["id"] for r in data["no_technique"]} >= {"C07", "C09", "C10", "C13", "C18", "C23"}
