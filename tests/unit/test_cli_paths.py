"""`pathtrace scan` also reports attack paths, from the same snapshot, offline."""

import json
import pathlib

from pathtrace.cli import main
from pathtrace.paths import load_assumed_breach

ROOT = pathlib.Path(__file__).resolve().parents[2]
HANDMADE = ROOT / "data" / "fixtures" / "handmade"
P1, P6, D1 = (str(HANDMADE / f"{n}.json") for n in ("p1", "p6", "d1"))


def test_scan_reports_the_p1_path_and_its_fix(capsys):
    assert main(["scan", "--from", P1, "--only", "C08"]) == 0
    out = capsys.readouterr().out
    assert "Attack paths: 1 found" in out
    assert "path-86003668" in out and "internet -> s3:pt-customer-data-suffix (4 hops)" in out
    assert "43.5" in out and "reaches internet -> sg:pt-web [tcp/22]" in out


def test_scan_finds_the_escalation_path_when_the_identity_is_assumed_breached(capsys):
    assert main(["scan", "--from", P6, "--only", "C04"]) == 0
    out = capsys.readouterr().out
    assert "user:dev-priya -> s3:pt-customer-data-suffix" in out
    assert "can-become user:dev-priya -> role:dev-fn-role [E3]" in out


def test_a_decoy_snapshot_has_no_paths(capsys):
    assert main(["scan", "--from", D1, "--only", "C05"]) == 0
    assert "Attack paths: 0 found" in capsys.readouterr().out


def test_no_paths_turns_the_analysis_off(capsys):
    assert main(["scan", "--from", P1, "--only", "C08", "--no-paths"]) == 0
    out = capsys.readouterr().out
    assert "skipped (turned off with --no-paths)" in out and "path-" not in out


def test_json_output_has_the_paths_with_route_score_and_cut(capsys):
    assert main(["scan", "--from", P1, "--only", "C08", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    [path] = doc["attack_paths"]["paths"]
    assert path["entry"] == "internet" and round(path["score"]) == 43
    assert path["route"][0] == ["reaches", "tcp/22", "sg:pt-web"]
    assert path["best_cut"] == [{"src": "internet", "dst": "sg:pt-web", "type": "reaches", "key": "tcp/22"}]
    assert any(
        "dev-priya" in w for w in doc["attack_paths"]["warnings"]
    )  # names in the shared file that this snapshot lacks


def test_a_custom_assumed_breach_file(tmp_path, capsys):
    only_priya = tmp_path / "breach.yaml"
    only_priya.write_text("assumed_breach:\n  - dev-priya\n", encoding="utf-8")
    assert main(["scan", "--from", P6, "--only", "C04", "--assumed-breach", str(only_priya)]) == 0
    out = capsys.readouterr().out
    assert "note:" not in out and "user:dev-priya" in out


def test_without_the_assumed_breach_identity_the_escalation_path_is_not_a_path(tmp_path, capsys):
    empty = tmp_path / "none.yaml"
    empty.write_text("assumed_breach: []\n", encoding="utf-8")
    assert main(["scan", "--from", P6, "--only", "C04", "--assumed-breach", str(empty)]) == 0
    assert "Attack paths: 0 found" in capsys.readouterr().out


def test_a_snapshot_without_iam_data_still_gets_its_posture_checks(tmp_path, capsys):
    snap = json.loads((ROOT / "tests" / "fixtures" / "schemas" / "snapshot.json").read_text(encoding="utf-8"))
    path = tmp_path / "no_iam.json"
    path.write_text(json.dumps(snap), encoding="utf-8")
    assert main(["scan", "--from", str(path), "--only", "C08"]) == 0
    out = capsys.readouterr().out
    assert "C08" in out and "Attack paths: skipped" in out and "no IAM data" in out


def test_a_bad_assumed_breach_file_is_reported_not_a_traceback(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("assumed_breach: just-a-string\n", encoding="utf-8")
    assert main(["scan", "--from", P1, "--only", "C08", "--assumed-breach", str(bad)]) == 0
    assert "Attack paths: skipped" in capsys.readouterr().out


def test_the_shipped_assumed_breach_file_lists_the_lab_identities():
    names = load_assumed_breach(ROOT / "labs" / "assumed_breach.yaml")
    assert {"dev-priya", "ci-bot", "contractor", "intern-role", "support-user"} <= set(names)


def test_a_malformed_assumed_breach_list_is_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("assumed_breach: [1, 2]\n", encoding="utf-8")
    try:
        load_assumed_breach(bad)
    except ValueError as exc:
        assert "list of names" in str(exc)
    else:
        raise AssertionError("expected ValueError")
