"""What each dashboard page shows. The views are plain data, so no Streamlit or browser is needed."""

import json
import shutil
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from pathtrace.dashboard import inputs, views
from pathtrace.dashboard.workspace import Workspace
from tests.unit import dashboard_cases

DEMO = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "demo"
WS = Workspace(DEMO)
SSH = "path-86003668"


def copy_demo(tmp_path: Path, *skip: str) -> Path:
    target = tmp_path / "ws"
    shutil.copytree(DEMO, target, ignore=shutil.ignore_patterns(*skip) if skip else None)
    return target


# ---------- the demo workspace ----------


def test_the_committed_demo_data_is_up_to_date():
    """If this fails, run `python -m tests.unit.dashboard_cases --write`."""
    on_disk = {
        p.relative_to(DEMO).as_posix(): p.read_text(encoding="utf-8") for p in DEMO.rglob("*") if p.is_file()
    }
    assert on_disk == dashboard_cases.files()


def test_the_workspace_lists_its_scans_oldest_first_and_has_no_problems():
    assert WS.names() == ["vuln", "nearmiss", "clean"]
    assert WS.problems == {}
    assert WS.context() is not None and WS.otx_dir is not None and WS.bundles() == []


def test_a_missing_or_broken_input_is_a_problem_not_a_crash(tmp_path):
    root = copy_demo(tmp_path)
    (root / "hygiene.json").write_text("{not json", encoding="utf-8")
    (root / "responses.json").write_text('{"runs": [{"run_id": 1}]}', encoding="utf-8")
    (root / "snapshots" / "broken.json").write_text("[]", encoding="utf-8")
    ws = Workspace(root)
    assert ws.names() == ["vuln", "nearmiss", "clean"]  # the unreadable scan is left out
    assert ws.hygiene() is None and ws.responses() is None
    assert set(ws.problems) >= {"hygiene.json", "responses.json", "snapshots/broken.json"}
    assert len(views.problems(ws)) == 3
    assert views.hygiene(ws) == {"available": False} and views.response(ws)["available"] is False


def test_an_empty_workspace_has_no_scans(tmp_path):
    assert Workspace(tmp_path).names() == []


# ---------- Overview ----------


def test_overview_counts_findings_and_paths_by_severity():
    data = views.overview(WS, "vuln")
    assert data["findings"] == 16 and data["findings_by_severity"] == {
        "critical": 2,
        "high": 9,
        "medium": 4,
        "low": 1,
    }
    assert (
        data["paths"] == 24
        and sum(data["paths_by_severity"].values()) == 24
        and data["conditional_paths"] == 0
    )
    assert data["top_paths"][0]["score"] >= data["top_paths"][-1]["score"]
    assert data["checks_skipped"] > 0 and data["region"] == "ap-southeast-2"


def test_overview_shows_the_trend_across_scans_and_the_spend():
    data = views.overview(WS, "clean")
    assert [t["scan"] for t in data["trend"]] == ["vuln", "nearmiss", "clean"]
    assert [t["paths"] for t in data["trend"]] == [24, 0, 0]
    assert data["spend"] == {"month_to_date_usd": 3.2, "budget_usd": 25.0, "percent": 12.8}


def test_the_clean_and_near_miss_labs_have_no_paths():
    for name in ("clean", "nearmiss"):
        data = views.overview(WS, name)
        assert data["paths"] == 0 and data["top_paths"] == []


# ---------- Findings ----------


def test_findings_list_every_check_with_its_result():
    data = views.findings(WS, "vuln")
    assert len(data["catalogue"]) == 25
    assert {r["result"].split(":")[0].split(" ")[0] for r in data["catalogue"]} >= {"pass", "skipped"}
    assert [r["severity"] for r in data["rows"]] == sorted(
        (r["severity"] for r in data["rows"]), key=views._rank
    )
    first = data["rows"][0]
    assert first["cis_area"] and first["fix_hint"] and first["evidence"].startswith("{")
    assert sum(data["by_cis_area"].values()) == len(data["rows"])
    assert all(s["reason"] for s in data["skipped"])


def test_findings_evidence_is_cut_short():
    assert all(len(r["evidence"]) <= views.MAX_EVIDENCE + 3 for r in views.findings(WS, "vuln")["rows"])


# ---------- Attack paths ----------


def test_attack_paths_are_ranked_with_their_factors_and_cheapest_fix():
    rows = views.attack_paths(WS, "vuln")["rows"]
    assert [r["rank"] for r in rows] == list(range(1, 25))
    assert [r["score"] for r in rows] == sorted((r["score"] for r in rows), reverse=True)
    ssh = next(r for r in rows if r["path_id"] == SSH)
    assert (ssh["E"], ssh["I"], ssh["hops"]) == (1.0, 0.9, 4) and "reaches internet -> sg:pt-web" in ssh[
        "cheapest_fix"
    ]


def test_a_path_detail_explains_the_score():
    detail = views.path_detail(WS, "vuln", SSH)
    assert detail is not None and detail["score"] == 43.45 and detail["band"] == "medium"
    assert [b["factor"].split()[0] for b in detail["breakdown"]] == ["E", "I", "A", "T", "O"]
    assert "= 43.45" in detail["formula"]
    assert sum(e["in_cheapest_cut"] for e in detail["edges"]) == 1
    assert views.path_detail(WS, "vuln", "path-nope") is None


def test_the_path_picture_marks_the_cut_and_what_a_patch_removed():
    path = WS.scan("vuln").path(SSH)
    assert path is not None
    dot = views.path_dot(path, cut=path.best_cut)
    assert dot.startswith("digraph") and "#d62728" in dot and 'label="reaches tcp/22"' in dot
    gone = views.path_dot(path, removed=path.best_cut)
    assert "dashed" in gone and "#d62728" not in gone


def test_a_hostile_name_cannot_break_out_of_the_picture():
    assert '\\"' in views._dot('a"b') and "\n" not in views._dot("a\nb") and views._dot("a\\b") == "a\\\\b"


def test_propose_a_fix_runs_the_baseline_and_the_verifier():
    fix = views.propose_fix(WS, "vuln", SSH)
    assert fix is not None and fix["verified"] and fix["patch"]["ops"][0]["op"] == "sg.revoke_ingress"
    assert [c["status"] for c in fix["checks"][:5]] == ["pass"] * 5 and fix["complete"] is False
    assert fix["replay_size"] == 8 and fix["replay_applicable"] == 8
    assert views.propose_fix(WS, "vuln", "path-nope") is None
    assert views.propose_fix(WS, "vuln", SSH) == fix  # kept, not recomputed


# ---------- Provenance ----------


def test_provenance_gives_each_edge_its_creating_change_and_the_path_its_birth():
    data = views.provenance(WS, "vuln", SSH)
    assert data is not None and data["available"]
    assert data["birth_time"] == "2026-12-02T14:07:11+00:00" and data["completing_edge"].startswith("reaches")
    assert data["confidence"] == {"confirmed": 1, "unknown": 2, "inferred": 1}
    assert data["drift"] is True and data["origins"] == {"manual": 1, "unknown": 2, "iac": 1}
    first = data["rows"][0]
    assert first["event_name"] == "AuthorizeSecurityGroupIngress" and first["actor"].endswith("dev-priya")


def test_without_provenance_every_edge_is_unknown_and_says_why(tmp_path):
    root = copy_demo(tmp_path)
    shutil.rmtree(root / "provenance")
    data = views.provenance(Workspace(root), "vuln", SSH)
    assert data is not None and not data["available"] and data["confidence"] == {"unknown": 4}
    assert data["birth_time"] is None and "no provenance data" in data["rows"][0]["reason"]
    assert views.provenance(Workspace(root), "vuln", "path-nope") is None


# ---------- Alerts and incidents ----------


def test_alerts_are_joined_to_paths_enriched_and_rescored():
    data = views.alerts(WS, "vuln")
    assert data["available"] and data["events"] == 4 and data["otx_mode"] == "fixture"
    rules = [a["rule_id"] for a in data["alerts"]]
    assert "PT-D03" in rules and rules.count("PT-D10") == 2
    used = [a for a in data["alerts"] if any(r.startswith("uses-edge") for r in a["relations"])]
    assert used and used[0]["otx_pulses"] == 12 and used[0]["in_progress"]
    rescored = {p["path_id"]: p for p in data["paths"]}
    assert rescored[SSH]["before"] == 43.45 and round(rescored[SSH]["after"]) == 71
    assert all(p["after"] >= p["before"] for p in data["paths"])  # a score never goes down
    assert data["alerts"][0]["severity"] in ("critical", "high")


def test_alerts_include_stitched_sessions_with_tactics_and_walked_edges():
    sessions = views.alerts(WS, "vuln")["sessions"]
    attacker = next(s for s in sessions if s["principal"].endswith("web-role"))
    assert attacker["source_ips"] == ["198.51.100.7"] and attacker["tactics"] and attacker["edges_walked"]
    assert [s["time"] for s in attacker["steps"]] == sorted(s["time"] for s in attacker["steps"])


def test_a_scan_with_no_events_says_so():
    data = views.alerts(WS, "clean")
    assert data == {
        "available": False,
        "reason": "no events/clean.json in the workspace",
        "alerts": [],
        "paths": [],
        "sessions": [],
    }


def test_without_recorded_otx_answers_alerts_carry_no_threat_intelligence(tmp_path):
    root = copy_demo(tmp_path)
    shutil.rmtree(root / "otx")
    data = views.alerts(Workspace(root), "vuln")
    assert data["otx_mode"] == "off" and all(a["otx_pulses"] is None for a in data["alerts"])
    assert all(p["T"] == 0 for p in data["paths"])


# ---------- Response ----------


def test_response_reports_mttd_mttr_and_the_approval_queue():
    data = views.response(WS)
    assert data["available"] and len(data["runs"]) == 7 and data["counts"]["done"] == 3
    assert (
        data["mttd"]["n"] == 7
        and data["mttd"]["median"] == pytest.approx(3.5)
        and data["mttd"]["p95"] == pytest.approx(214.6)
    )
    assert data["mttr"]["n"] == 3 and data["mttr"]["median"] == 14.0 and data["mttr"]["max"] == 18.6
    assert data["slowest_step"]["step"] == "acted"
    assert [q["run_id"] for q in data["queue"]] == ["run-2"] and data["queue"][0]["patch"]["ops"]
    assert [r["time"] for r in data["runs"]] == sorted((r["time"] for r in data["runs"]), reverse=True)


def test_mttd_and_mttr_are_reported_separately_for_regional_and_polled_events():
    data = views.response(WS)
    regional, polled = data["by_delivery"]["regional"], data["by_delivery"]["global"]
    assert regional["runs"] == 5 and polled["runs"] == 2
    assert regional["mttd"]["median"] == pytest.approx(3.2) and regional["mttd"]["p95"] == 4.1
    assert polled["mttd"]["median"] == pytest.approx(190.95) and polled["mttd"]["max"] == pytest.approx(214.6)
    assert regional["mttr"]["n"] == 3 and polled["mttr"] is None  # the polled runs were not applied
    delivery = {r["run_id"]: r["delivery"] for r in data["runs"]}
    assert delivery["run-3"] == delivery["run-6"] == "global" and delivery["run-0"] == "regional"


def test_a_workspace_without_polled_runs_has_only_the_regional_group(tmp_path):
    root = copy_demo(tmp_path)
    file = json.loads((root / "responses.json").read_text(encoding="utf-8"))
    for run in file["runs"]:
        run.pop("delivery", None)  # a file from before the field existed: everything is regional
    (root / "responses.json").write_text(json.dumps(file), encoding="utf-8")
    data = views.response(Workspace(root))
    assert list(data["by_delivery"]) == ["regional"] and data["by_delivery"]["regional"]["runs"] == 7


def test_the_queue_and_undo_rows_carry_the_patch_ids_a_person_must_confirm():
    data = views.response(WS)
    assert data["queue"][0]["patch_id"] == "pt-86003668-01"
    assert {r["run_id"]: r["undo_patch_id"] for r in data["runs"]}["run-4"] == "pt-auto-4"


def test_a_delivery_other_than_regional_or_global_is_refused():
    run = json.loads((DEMO / "responses.json").read_text(encoding="utf-8"))["runs"][0]
    with pytest.raises(ValueError):
        inputs.ResponseRun.model_validate({**run, "delivery": "eventbridge-us-east-1"})


def test_only_applied_runs_with_an_undo_record_can_be_undone():
    runs = {r["run_id"]: r for r in views.response(WS)["runs"]}
    assert (
        runs["run-4"]["undo_available"]
        and not runs["run-0"]["undo_available"]
        and not runs["run-2"]["undo_available"]
    )


# ---------- Verification ----------


def test_verification_shows_the_checks_the_diff_and_both_pictures():
    data = views.verification(WS, "vuln", SSH)
    assert data is not None and data["verified"]
    assert [c["id"] for c in data["checks"]] == ["V0", "V1", "V2", "V3", "V4", "V5", "V6"]
    assert data["removed_edges"] and any("tcp/22" in e for e in data["removed_edges"])
    assert (
        SSH in data["diff"]["paths_removed"]
        and "dashed" in data["dot_after"]
        and "#d62728" in data["dot_before"]
    )
    assert any("still reachable" in w for w in data["warnings"])
    assert views.verification(WS, "vuln", "path-nope") is None


def test_the_evidence_bundle_downloads_as_a_zip():
    payload = views.bundle_zip(WS, "vuln", SSH)
    assert payload is not None
    with zipfile.ZipFile(BytesIO(payload)) as archive:
        names = sorted(n.split("/", 1)[1] for n in archive.namelist())
        assert "manifest.json" in names and "verdict.json" in names and "graph_after.json" in names
        manifest = json.loads(archive.read(archive.namelist()[0].split("/")[0] + "/manifest.json"))
        assert manifest["passed"] is True
    assert views.bundle_zip(WS, "vuln", "path-nope") is None


def test_bundles_in_the_workspace_are_listed_with_their_transcript(tmp_path):
    from pathtrace.agent.core import Agent
    from pathtrace.agent.providers.offline import OfflineProvider
    from pathtrace.agent.transcript import add_transcript
    from pathtrace.verify.bundle import write_bundle

    root = copy_demo(tmp_path)
    ws = Workspace(root)
    verifier = ws.verifier("vuln")
    result = Agent(verifier, OfflineProvider(verifier)).run(SSH)
    folder = write_bundle(root / "bundles", verifier, result.run)  # type: ignore[arg-type]
    add_transcript(folder, result)
    listed = views.verification(Workspace(root), "vuln", SSH)["bundles"]  # type: ignore[index]
    assert [b["folder"] for b in listed] == [folder.name]
    assert (
        listed[0]["verdict"]["patch_id"] == result.run.patch.patch_id and listed[0]["transcript"]["verified"]
    )  # type: ignore[union-attr]


# ---------- Hygiene ----------


def test_hygiene_lists_billable_resources_dearest_first_and_the_budget():
    data = views.hygiene(WS)
    assert data["available"] and [r["type"] for r in data["resources"]][0] == "nat-gateway"
    assert (
        data["billable_now_usd"] == 41.0
        and data["spend"]["percent"] == 12.8
        and not data["spend"]["over_budget"]
    )
    assert list(data["spend"]["by_service"])[0] == "Amazon EC2"


def test_spend_over_budget_is_flagged(tmp_path):
    root = copy_demo(tmp_path)
    file = json.loads((root / "hygiene.json").read_text(encoding="utf-8"))
    file["spend"]["month_to_date_usd"] = 30.0
    (root / "hygiene.json").write_text(json.dumps(file), encoding="utf-8")
    assert views.hygiene(Workspace(root))["spend"]["over_budget"] is True


# ---------- the input files ----------


def test_a_response_run_knows_its_mttd_mttr_and_steps():
    run = inputs.ResponsesFile.model_validate(
        json.loads((DEMO / "responses.json").read_text(encoding="utf-8"))
    ).runs[0]
    assert run.mttd == pytest.approx(3.2) and run.mttr == pytest.approx(14.0)
    assert run.steps() == pytest.approx({"received": 1.1, "alerted": 2.1, "acted": 6.2, "verified": 4.6})


@pytest.mark.parametrize(
    "bad",
    [
        {
            "run_id": "r",
            "rule_id": "D03",
            "severity": "high",
            "resource": "x",
            "action": "a",
            "mode": "auto",
            "status": "done",
            "t0": "2026-12-02T14:07:11Z",
        },
        {
            "run_id": "r",
            "rule_id": "PT-D03",
            "severity": "urgent",
            "resource": "x",
            "action": "a",
            "mode": "auto",
            "status": "done",
            "t0": "2026-12-02T14:07:11Z",
        },
        {
            "run_id": "r",
            "rule_id": "PT-D03",
            "severity": "high",
            "resource": "x",
            "action": "a",
            "mode": "auto",
            "status": "done",
            "t0": "yesterday",
        },
        {
            "run_id": "r",
            "rule_id": "PT-D03",
            "severity": "high",
            "resource": "x",
            "action": "a",
            "mode": "auto",
            "status": "done",
            "t0": "2026-12-02T14:07:11Z",
            "extra": 1,
        },
    ],
)
def test_a_response_run_that_does_not_fit_the_contract_is_refused(bad):
    with pytest.raises(ValueError):
        inputs.ResponseRun.model_validate(bad)
