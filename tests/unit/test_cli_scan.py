"""`pathtrace scan --from FILE`: posture checks on a saved snapshot, offline."""

import json
import pathlib

from pathtrace.cli import main

ROOT = pathlib.Path(__file__).resolve().parents[2]
P1 = str(ROOT / "data" / "fixtures" / "handmade" / "p1.json")
P6 = str(ROOT / "data" / "fixtures" / "handmade" / "p6.json")


def test_no_command_prints_help(capsys):
    assert main([]) == 0
    assert "scan" in capsys.readouterr().out


def test_scan_prints_findings_worst_first_and_the_skipped_checks(capsys):
    assert main(["scan", "--from", P1]) == 0
    out = capsys.readouterr().out
    assert "3 findings" in out
    assert "13 skipped" in out
    assert out.index("C08") < out.index("C09")  # high before medium
    assert "Skipped" in out
    assert "C10" in out


def test_scan_json(capsys):
    assert main(["scan", "--from", P1, "--format", "json", "--only", "C08"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["checks_run"] == ["C08"]
    assert [f["check_id"] for f in doc["findings"]] == ["C08"]
    assert doc["skipped"] == []


def test_scan_only_accepts_lowercase_and_spaces(capsys):
    assert main(["scan", "--from", P6, "--only", "c04, c08", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["checks_run"] == ["C04", "C08"]


def test_scan_with_a_database_compares_with_the_previous_scan(tmp_path, capsys):
    db = str(tmp_path / "findings.sqlite")
    assert main(["scan", "--from", P1, "--env", "vuln", "--db", db]) == 0
    assert "Saved as scan 1" in capsys.readouterr().out
    assert main(["scan", "--from", P1, "--env", "vuln", "--db", db]) == 0
    out = capsys.readouterr().out
    assert "0 new, 0 fixed, 3 unchanged, 0 not assessed" in out
    assert main(["scan", "--from", P6, "--env", "vuln", "--db", db]) == 0
    assert "1 new, 3 fixed, 0 unchanged" in capsys.readouterr().out


def test_a_different_env_is_not_compared(tmp_path, capsys):
    db = str(tmp_path / "findings.sqlite")
    main(["scan", "--from", P1, "--env", "vuln", "--db", db])
    capsys.readouterr()
    main(["scan", "--from", P6, "--env", "clean", "--db", db])
    assert "Against scan" not in capsys.readouterr().out


def test_missing_file_is_an_error_not_a_traceback(capsys):
    assert main(["scan", "--from", "no-such-file.json"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_invalid_snapshot_is_an_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["scan", "--from", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_unknown_check_is_an_error(capsys):
    assert main(["scan", "--from", P1, "--only", "C99"]) == 2
    assert "C99" in capsys.readouterr().err


def test_control_characters_in_names_cannot_reach_the_terminal(tmp_path, capsys):
    data = json.loads(pathlib.Path(P1).read_text(encoding="utf-8"))
    sg = data["services"]["ec2_vpc"]["security_groups"][1]
    sg["arn"] = "arn:aws:ec2:ap-southeast-2:111122223333:security-group/\x1b[31mred"
    hostile = tmp_path / "hostile.json"
    hostile.write_text(json.dumps(data), encoding="utf-8")
    assert main(["scan", "--from", str(hostile), "--only", "C08"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "?[31mred" in out
