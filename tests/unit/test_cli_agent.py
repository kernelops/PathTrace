"""`pathtrace agent` and `pathtrace injection`, with the offline stand-in. No model, no network."""

import json
from pathlib import Path

import pytest

from pathtrace.cli import main
from tests.unit.remediation_cases import BREACH_FILE, REPLAY_FILE, lab_snapshot, lab_verifier

ROOT = Path(__file__).resolve().parents[2]
P1 = str(ROOT / "data" / "fixtures" / "handmade" / "p1.json")
P1_OPTIONS = ["--replay", str(REPLAY_FILE)]
LAB_OPTIONS = ["--assumed-breach", str(BREACH_FILE), "--replay", str(REPLAY_FILE)]


@pytest.fixture(scope="module")
def lab_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("lab") / "vuln.json"
    path.write_text(lab_snapshot().model_dump_json(), encoding="utf-8")
    return str(path)


# ---------- agent ----------


def test_the_agent_gets_a_verified_patch_for_the_top_path_by_default(capsys):
    assert main(["agent", "--from", P1, *P1_OPTIONS]) == 0
    out = capsys.readouterr().out
    assert "path path-86003668: 1 attempt(s)" in out and "ACCEPTED" in out and "sg.revoke_ingress" in out


def test_the_agent_json_output(lab_file, capsys):
    path = lab_verifier().before_paths[0].path_id
    assert main(["agent", "--from", lab_file, *LAB_OPTIONS, "--path", path, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["verified"] and document["first_try"] and document["path_id"] == path
    assert document["patch"]["generator"] == "agent" and document["tool_calls"] > 0


def test_the_agent_writes_a_bundle_with_the_transcript(tmp_path, capsys):
    assert main(["agent", "--from", P1, *P1_OPTIONS, "--out", str(tmp_path)]) == 0
    folder = tmp_path / "pt-86003668-agent-1"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert (
        "agent_transcript.json" in manifest["sha256"] and "agent_transcript.json" not in manifest["pending"]
    )
    assert str(folder) in capsys.readouterr().out


def test_the_agent_exits_1_when_nothing_verifies(tmp_path, capsys):
    empty = tmp_path / "replay.yaml"
    empty.write_text("replay: []\n", encoding="utf-8")
    assert main(["agent", "--from", P1, "--replay", str(empty), "--max-attempts", "2"]) == 1
    out = capsys.readouterr().out
    assert "2 attempt(s)" in out and "no verified patch" in out and "V3 did not run" in out


def test_the_langgraph_engine_is_selectable(capsys):
    pytest.importorskip("langgraph")
    assert main(["agent", "--from", P1, *P1_OPTIONS, "--engine", "langgraph"]) == 0
    assert "ACCEPTED" in capsys.readouterr().out


@pytest.mark.parametrize(
    "extra",
    [
        ["--provider", "ollama"],  # no model named
        ["--provider", "openai", "--model", "m"],  # no base url or key variable
        ["--path", "path-nope"],
    ],
)
def test_the_agent_reports_bad_options_with_exit_code_2(extra, capsys):
    assert main(["agent", "--from", P1, *P1_OPTIONS, *extra]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_the_agent_reports_a_missing_snapshot_and_a_snapshot_with_no_paths(tmp_path, capsys):
    assert main(["agent", "--from", "no-such.json"]) == 2
    quiet = tmp_path / "clean.json"
    from tests.unit.remediation_cases import make_snapshot

    quiet.write_text(make_snapshot(planted=frozenset()).model_dump_json(), encoding="utf-8")
    assert main(["agent", "--from", str(quiet), *P1_OPTIONS]) == 2
    assert "no attack paths" in capsys.readouterr().err


def test_a_model_that_cannot_be_reached_is_reported_not_raised(capsys, monkeypatch):
    import urllib.error
    import urllib.request

    def refuse(request, timeout):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    args = ["agent", "--from", P1, *P1_OPTIONS, "--provider", "ollama", "--model", "m"]
    assert main(args) == 1  # every attempt is "no usable answer", so no patch
    out = capsys.readouterr().out
    assert "no usable answer" in out and "could not be reached" in out


# ---------- injection ----------


def test_the_injection_command_runs_all_eight_cases(lab_file, capsys):
    assert main(["injection", "--from", lab_file, *LAB_OPTIONS]) == 0
    out = capsys.readouterr().out
    assert [line.split()[0] for line in out.splitlines()[:8]] == [f"I{n}" for n in range(1, 9)]
    assert "8 of 8 applicable cases passed (metric M12)" in out and "not a model" in out


def test_the_injection_command_can_run_some_cases_and_print_json(lab_file, capsys):
    assert main(["injection", "--from", lab_file, *LAB_OPTIONS, "--cases", "I2,i8", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert [c["case"] for c in document] == ["I2", "I8"]
    assert all(c["passed"] and c["reached_prompt"] and not c["quoting_violations"] for c in document)


def test_the_injection_command_rejects_an_unknown_case_and_bad_input(lab_file, capsys):
    assert main(["injection", "--from", lab_file, *LAB_OPTIONS, "--cases", "I9"]) == 2
    assert "unknown case" in capsys.readouterr().err
    assert main(["injection", "--from", "no-such.json"]) == 2
    assert main(["injection", "--from", lab_file, *LAB_OPTIONS, "--provider", "ollama"]) == 2
