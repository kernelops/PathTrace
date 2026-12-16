"""`pathtrace fix` and `pathtrace verify`, offline."""

import json
from pathlib import Path

import pytest

from pathtrace.cli import main
from tests.unit.remediation_cases import BREACH_FILE, REPLAY_FILE, lab_snapshot, lab_verifier, patch

ROOT = Path(__file__).resolve().parents[2]
P1 = str(ROOT / "data" / "fixtures" / "handmade" / "p1.json")
P1_PATH = "path-86003668"


@pytest.fixture(scope="module")
def lab_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab") / "vuln.json"
    path.write_text(lab_snapshot().model_dump_json(), encoding="utf-8")
    return str(path)


LAB_OPTIONS = ["--assumed-breach", str(BREACH_FILE), "--replay", str(REPLAY_FILE)]
P1_OPTIONS = ["--replay", str(REPLAY_FILE)]


def test_fix_prints_a_verified_patch_for_the_p1_path(capsys):
    assert main(["fix", "--from", P1, *P1_OPTIONS]) == 0
    out = capsys.readouterr().out
    assert P1_PATH in out and "sg.revoke_ingress" in out and "V0 ok  V1 ok  V2 ok  V3 ok  V4 ok" in out
    assert "1 of 1 paths have a verified fix" in out and "replay set: 8 actions, 1 allowed today" in out


def test_fix_json_has_the_patch_the_verdict_and_the_replay_size(capsys):
    assert main(["fix", "--from", P1, *P1_OPTIONS, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    (entry,) = document["paths"]
    assert entry["verified"] and entry["patch"]["ops"][0]["op"] == "sg.revoke_ingress"
    assert entry["verdict"]["replay_size"] == 8 and document["replay_applicable"] == 1
    assert [c["status"] for c in entry["verdict"]["checks"][:5]] == ["pass"] * 5


def test_fix_can_write_an_evidence_bundle(tmp_path, capsys):
    assert main(["fix", "--from", P1, *P1_OPTIONS, "--out", str(tmp_path)]) == 0
    folder = tmp_path / "pt-86003668-01"
    assert (folder / "manifest.json").is_file() and (folder / "verdict.json").is_file()
    assert str(folder) in capsys.readouterr().out


def test_fix_every_path_of_the_lab_finds_a_verified_patch(lab_file, capsys):
    assert main(["fix", "--from", lab_file, "--all", "--format", "json", *LAB_OPTIONS]) == 0
    document = json.loads(capsys.readouterr().out)
    assert len(document["paths"]) == 24 and all(p["verified"] for p in document["paths"])
    assert document["replay_size"] == 8


def test_fix_by_default_takes_only_the_top_paths(lab_file, capsys):
    assert main(["fix", "--from", lab_file, "--format", "json", *LAB_OPTIONS]) == 0
    assert len(json.loads(capsys.readouterr().out)["paths"]) == 5
    assert main(["fix", "--from", lab_file, "--top", "2", "--format", "json", *LAB_OPTIONS]) == 0
    assert len(json.loads(capsys.readouterr().out)["paths"]) == 2


def test_fix_one_named_path_and_a_missing_one(lab_file, capsys):
    chosen = lab_verifier().before_paths[3].path_id
    assert main(["fix", "--from", lab_file, "--path", chosen, "--format", "json", *LAB_OPTIONS]) == 0
    assert [p["path_id"] for p in json.loads(capsys.readouterr().out)["paths"]] == [chosen]
    assert main(["fix", "--from", lab_file, "--path", "path-nope", *LAB_OPTIONS]) == 2
    assert "no such path" in capsys.readouterr().err


def test_fix_exits_1_when_a_path_has_no_verified_fix(tmp_path, capsys):
    empty = tmp_path / "replay.yaml"
    empty.write_text("replay: []\n", encoding="utf-8")
    assert main(["fix", "--from", P1, "--replay", str(empty)]) == 1
    out = capsys.readouterr().out
    assert "no verified fix" in out and "V3 did not run" in out


def test_history_joins_the_hand_written_replay_set(tmp_path, capsys):
    from tests.unit.detect_cases import envelope, record, role_session

    events = tmp_path / "events.json"
    events.write_text(
        json.dumps(
            [envelope(record("h1", "s3.amazonaws.com", "ListBuckets", identity=role_session("web-role")))]
        ),
        encoding="utf-8",
    )
    assert main(["fix", "--from", P1, *P1_OPTIONS, "--events", str(events), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["replay_size"] == 9


def test_fix_reports_bad_input_with_exit_code_2(tmp_path, capsys):
    assert main(["fix", "--from", "no-such.json"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err
    assert main(["fix", "--from", P1, "--replay", str(tmp_path / "missing.yaml")]) == 2
    assert main(["fix", "--from", P1, "--events", str(tmp_path / "missing.json")]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


# ---------- verify ----------


def write_patch(tmp_path, *ops, path=P1_PATH):
    file = tmp_path / "patch.json"
    file.write_text(json.dumps(patch(path, *ops)), encoding="utf-8")
    return str(file)


def test_verify_accepts_a_good_patch(tmp_path, capsys):
    good = {"op": "sg.revoke_ingress", "sg": "sg-0a1b2c3d4e5f60718", "port": 22, "cidr": "0.0.0.0/0"}
    assert main(["verify", "--from", P1, *P1_OPTIONS, "--patch", write_patch(tmp_path, good)]) == 0
    out = capsys.readouterr().out
    assert "PASSED" in out and "V1 pass" in out and "V6 skipped" in out


def test_verify_rejects_a_patch_that_misses_the_path(tmp_path, capsys):
    wrong = {"op": "sg.revoke_ingress", "sg": "sg-0a1b2c3d4e5f60718", "port": 80, "cidr": "0.0.0.0/0"}
    assert main(["verify", "--from", P1, *P1_OPTIONS, "--patch", write_patch(tmp_path, wrong)]) == 1
    assert "REJECTED" in capsys.readouterr().out


def test_verify_json_and_bundle(tmp_path, capsys):
    good = {"op": "sg.revoke_ingress", "sg": "sg-0a1b2c3d4e5f60718", "port": 22, "cidr": "0.0.0.0/0"}
    out_dir = tmp_path / "bundles"
    args = [
        "verify",
        "--from",
        P1,
        *P1_OPTIONS,
        "--patch",
        write_patch(tmp_path, good),
        "--format",
        "json",
        "--out",
        str(out_dir),
    ]
    assert main(args) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["passed"] is True and Path(document["bundle"], "manifest.json").is_file()


def test_verify_says_why_a_patch_outside_the_language_is_refused(tmp_path, capsys):
    assert (
        main(
            [
                "verify",
                "--from",
                P1,
                "--patch",
                write_patch(tmp_path, {"op": "s3.delete_bucket", "bucket": "b"}),
            ]
        )
        == 1
    )
    out = capsys.readouterr().out
    assert "V0 fail" in out and "not valid" in out


def test_verify_reports_a_missing_or_unreadable_patch_with_exit_code_2(tmp_path, capsys):
    assert main(["verify", "--from", P1, "--patch", str(tmp_path / "missing.json")]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    assert main(["verify", "--from", P1, "--patch", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


# ---------- the --aws live second opinion (V5/V6) ----------


def test_aws_checks_are_off_unless_asked_for():
    import argparse

    from pathtrace.cli import _aws_checks

    assert _aws_checks(argparse.Namespace()) is None
    assert _aws_checks(argparse.Namespace(aws=False)) is None


def test_the_aws_flag_builds_a_live_checker(monkeypatch):
    import argparse

    import boto3

    from pathtrace.cli import _aws_checks
    from pathtrace.verify.aws_checks import AwsChecks
    from tests.unit.test_executor import FakeSession

    monkeypatch.setattr(boto3, "Session", lambda **kwargs: FakeSession())
    checker = _aws_checks(argparse.Namespace(aws=True, aws_profile="pt-reader", region="ap-southeast-2"))
    assert isinstance(checker, AwsChecks)


# ---------- the replay file N7 owns ----------


def test_the_empty_stub_in_labs_gives_no_replay_set_so_v3_is_skipped(capsys):
    assert main(["fix", "--from", P1]) == 1  # the default is labs/replay_manual.yaml: `actions: []`
    out = capsys.readouterr().out
    assert "replay set: 0 actions" in out and "V3 did not run" in out


def test_the_stub_layout_is_understood(tmp_path, capsys):
    stub = tmp_path / "replay_manual.yaml"
    stub.write_text(
        "actions:\n"
        "  - {principal: role/web-role, action: s3:GetObject, "
        "resource: arn:aws:s3:::pt-customer-data-suffix/app/config.json}\n",
        encoding="utf-8",
    )
    assert main(["fix", "--from", P1, "--replay", str(stub), "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["replay_size"] == 1 and document["replay_applicable"] == 1
