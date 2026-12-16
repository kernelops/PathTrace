"""`pathtrace apply`: apply an approved patch to AWS and reverse it, with a recording fake session."""

import json

import boto3
import pytest

from pathtrace.cli import main
from tests.unit.test_executor import FakeSession

PATCH = {
    "patch_id": "pt-apply-01",
    "target_path": "P1",
    "generator": "baseline",
    "rationale": "close the open SSH rule",
    "ops": [{"op": "sg.revoke_ingress", "sg": "sg-0abc", "port": 22, "cidr": "0.0.0.0/0"}],
}


@pytest.fixture
def fake_aws(monkeypatch):
    session = FakeSession()
    monkeypatch.setattr(boto3, "Session", lambda **kwargs: session)
    return session


def write(tmp_path, data, name="patch.json"):
    file = tmp_path / name
    file.write_text(json.dumps(data), encoding="utf-8")
    return str(file)


def test_apply_needs_exactly_one_of_patch_or_undo(tmp_path, capsys, fake_aws):
    assert main(["apply"]) == 2
    assert "exactly one" in capsys.readouterr().err
    both = ["apply", "--patch", write(tmp_path, PATCH), "--undo", write(tmp_path, PATCH, "u.json")]
    assert main(both) == 2
    assert "exactly one" in capsys.readouterr().err


def test_apply_refuses_to_touch_aws_without_yes(tmp_path, capsys, fake_aws):
    assert main(["apply", "--patch", write(tmp_path, PATCH)]) == 2
    assert "re-run with --yes" in capsys.readouterr().err
    assert fake_aws.clients == {}  # nothing was called


def test_apply_runs_the_patch_and_writes_an_undo_record(tmp_path, capsys, fake_aws):
    out = tmp_path / "undo.json"
    assert main(["apply", "--patch", write(tmp_path, PATCH), "--yes", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "applied patch pt-apply-01" in printed and str(out) in printed
    ec2 = fake_aws.clients["ec2"]
    assert any(method == "revoke_security_group_ingress" for method, _ in ec2.calls)
    record = json.loads(out.read_text(encoding="utf-8"))
    assert record["patch_id"] == "pt-apply-01" and record["steps"][0]["op"] == "sg.revoke_ingress"


def test_undo_reverses_the_change_from_the_record(tmp_path, capsys, fake_aws):
    out = tmp_path / "undo.json"
    assert main(["apply", "--patch", write(tmp_path, PATCH), "--yes", "--out", str(out)]) == 0
    capsys.readouterr()
    assert main(["apply", "--undo", str(out), "--yes"]) == 0
    assert "reversed patch pt-apply-01" in capsys.readouterr().out
    ec2 = fake_aws.clients["ec2"]
    assert any(method == "authorize_security_group_ingress" for method, _ in ec2.calls)


def test_undo_also_needs_yes(tmp_path, capsys, fake_aws):
    out = tmp_path / "undo.json"
    main(["apply", "--patch", write(tmp_path, PATCH), "--yes", "--out", str(out)])
    capsys.readouterr()
    assert main(["apply", "--undo", str(out)]) == 2
    assert "re-run with --yes" in capsys.readouterr().err


def test_apply_reports_a_bad_patch_file_with_exit_code_2(tmp_path, capsys, fake_aws):
    assert main(["apply", "--patch", str(tmp_path / "missing.json"), "--yes"]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    assert main(["apply", "--patch", str(bad), "--yes"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_apply_reports_an_unreadable_undo_record_with_exit_code_2(tmp_path, capsys, fake_aws):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"not": "an undo record"}), encoding="utf-8")
    assert main(["apply", "--undo", str(bad), "--yes"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err
