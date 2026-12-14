"""`pathtrace detect` and `pathtrace rules compile`, offline."""

import json
import shutil
from pathlib import Path

from pathtrace.cli import main

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "data" / "fixtures" / "detections"
CONTEXT = str(SAMPLES / "context.json")


def sample(rule: str, kind: str = "positive") -> str:
    return str(SAMPLES / f"{rule}.{kind}.json")


# ---------- detect ----------


def test_detect_prints_the_alert_for_a_positive_sample(capsys):
    assert main(["detect", "--events", sample("PT-D03"), "--context", CONTEXT]) == 0
    out = capsys.readouterr().out
    assert "1 events, 20 rules, 1 alerts" in out
    assert "PT-D03" in out and "T1686.001" in out and "dev-priya" in out


def test_detect_is_quiet_on_a_negative_sample(capsys):
    assert main(["detect", "--events", sample("PT-D03", "negative"), "--context", CONTEXT]) == 0
    assert "0 alerts" in capsys.readouterr().out


def test_detect_json_has_alerts_and_skipped_rules(capsys):
    assert main(["detect", "--events", sample("PT-D01"), "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert [a["rule_id"] for a in document["alerts"]] == ["PT-D01"]
    assert document["alerts"][0]["attack_technique"] == "T1685.002"
    assert {s["rule_id"] for s in document["skipped"]} >= {"PT-D10", "PT-D19"}  # no context file given
    assert document["events"] == 1


def test_detect_says_which_rules_could_not_run_without_a_context_file(capsys):
    assert main(["detect", "--events", sample("PT-D01")]) == 0
    out = capsys.readouterr().out
    assert "Not run" in out and "PT-D19" in out and "sensitive_buckets" in out


def test_detect_counts_a_burst_across_a_file(capsys):
    assert main(["detect", "--events", sample("PT-D12"), "--context", CONTEXT]) == 0
    assert "PT-D12" in capsys.readouterr().out


def test_detect_reads_several_files_and_a_cloudtrail_log(tmp_path, capsys):
    records = [
        json.loads(Path(sample(r)).read_text(encoding="utf-8"))["detail"] for r in ("PT-D01", "PT-D02")
    ]
    log = tmp_path / "trail.json"
    log.write_text(json.dumps({"Records": records}), encoding="utf-8")
    assert main(["detect", "--events", str(log), sample("PT-D03"), "--context", CONTEXT]) == 0
    out = capsys.readouterr().out
    assert "3 events" in out and all(r in out for r in ("PT-D01", "PT-D02", "PT-D03"))


def test_detect_reads_one_event_per_line(tmp_path, capsys):
    lines = [Path(sample(r)).read_text(encoding="utf-8") for r in ("PT-D01", "PT-D02")]
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(json.dumps(json.loads(t)) for t in lines) + "\n", encoding="utf-8")
    assert main(["detect", "--events", str(path), "--context", CONTEXT]) == 0
    assert "2 alerts" in capsys.readouterr().out


def test_detect_no_prefilter_runs_only_the_predicates(capsys):
    assert main(["detect", "--events", sample("PT-D03"), "--context", CONTEXT, "--no-prefilter"]) == 0
    assert "PT-D03" in capsys.readouterr().out


def test_detect_uses_a_rules_directory_when_given(tmp_path, capsys):
    folder = tmp_path / "rules"
    folder.mkdir()
    shutil.copy(ROOT / "rules" / "detections" / "PT-D03.yml", folder)
    assert main(["detect", "--events", sample("PT-D01"), "--rules", str(folder)]) == 0
    assert "1 rules, 0 alerts" in capsys.readouterr().out


def test_detect_reports_a_missing_file_with_exit_code_2(capsys):
    assert main(["detect", "--events", "no-such-file.json"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_detect_reports_a_bad_context_file_with_exit_code_2(tmp_path, capsys):
    bad = tmp_path / "context.json"
    bad.write_text(json.dumps({"privileged_roles": 5}), encoding="utf-8")
    assert main(["detect", "--events", sample("PT-D01"), "--context", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_detect_reports_a_file_that_is_not_json_with_exit_code_2(tmp_path, capsys):
    bad = tmp_path / "events.json"
    bad.write_text("this is not json\n", encoding="utf-8")
    assert main(["detect", "--events", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_detect_reports_an_event_it_cannot_read_with_exit_code_2(tmp_path, capsys):
    bad = tmp_path / "events.json"
    bad.write_text(json.dumps([{"eventName": "NoSource"}]), encoding="utf-8")
    assert main(["detect", "--events", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


# ---------- rules compile ----------


def test_rules_compile_writes_the_file_and_check_passes(tmp_path, capsys):
    out = tmp_path / "detections.json"
    assert main(["rules", "compile", "--out", str(out)]) == 0
    assert "Wrote 20 rules" in capsys.readouterr().out
    assert out.read_text(encoding="utf-8") == (ROOT / "infra" / "response" / "detections.json").read_text(
        encoding="utf-8"
    )
    assert main(["rules", "compile", "--out", str(out), "--check"]) == 0


def test_rules_compile_check_fails_when_the_file_is_stale_or_missing(tmp_path, capsys):
    out = tmp_path / "detections.json"
    assert main(["rules", "compile", "--out", str(out), "--check"]) == 1
    assert "out of date" in capsys.readouterr().err
    out.write_text("{}", encoding="utf-8")
    assert main(["rules", "compile", "--out", str(out), "--check"]) == 1


def test_rules_compile_reports_a_bad_rule_with_exit_code_2(tmp_path, capsys):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "PT-D01.yml").write_text("id: PT-D01\n", encoding="utf-8")
    assert main(["rules", "compile", "--rules", str(folder), "--out", str(tmp_path / "x.json")]) == 2
    assert "pathtrace: error" in capsys.readouterr().err
