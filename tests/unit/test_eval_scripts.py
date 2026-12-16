"""The scripts in eval/: they run, write their files, update the metrics table, and refuse bad input."""

import csv
import importlib.util
import json
from pathlib import Path

import pytest

from pathtrace.evaluation import outputs
from pathtrace.iam_eval import IamEvaluator
from pathtrace.iam_eval.crosscheck import write_results
from pathtrace.iam_eval.probes import generate_probes, write_probes
from pathtrace.normalise import load_snapshot
from tests.unit.test_eval_e2_e3 import ATTACH, SSH, USES, confirmed, path, truth, unknown
from tests.unit.test_iam_crosscheck import perfect_results

EVAL = outputs.REPO / "eval"
VULN = outputs.DEMO / "snapshots" / "vuln.json"


def script(name: str):
    spec = importlib.util.spec_from_file_location(f"eval_{name}", EVAL / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def metrics_rows(path: Path) -> dict[str, dict[str, str]]:
    return {r["id"]: r for r in csv.DictReader(path.open(encoding="utf-8"))}


def test_every_experiment_has_a_script_with_a_main():
    names = ["e1_recall", "e2_evaluator", "e3_provenance", "e7_agent", "e9_alerts", "e9_scale", "sensitivity"]
    for name in names:
        assert callable(script(name).main), name


def test_e1_writes_its_files_and_marks_the_metrics_met(tmp_path, capsys):
    out, table = tmp_path / "out", tmp_path / "metrics.csv"
    assert script("e1_recall").main(["--out", str(out), "--metrics", str(table)]) == 0
    text = capsys.readouterr().out
    assert "12 of 12 planted paths found" in text and "8 of 8 planted findings found" in text
    assert "0 paths on clean, 0 on the decoys" in text
    assert {p.name for p in out.iterdir()} == {"e1_paths.csv", "e1_findings.csv", "e1_recall.svg"}
    rows = metrics_rows(table)
    assert rows["M1"]["status"] == "target met" and rows["M1"]["basis"] == "synthetic lab"
    assert "18 of 23 applicable checks could run" in rows["M1"]["note"]
    assert "not run: C03, C11, C12, C19, C25" in rows["M1"]["note"]
    assert "not applicable on this account type: C01, C02" in rows["M1"]["note"]
    assert rows["M2"]["result"] == "0 on clean, 0 on decoys"
    assert rows["M3"]["status"] == "not measured"


def test_e1_exits_1_when_a_target_is_missed(tmp_path, capsys):
    labs = tmp_path / "labs"
    labs.mkdir()
    for name in ("vuln", "nearmiss", "clean"):
        text = (outputs.DEMO / "snapshots" / f"{name}.json").read_text(encoding="utf-8")
        if name == "vuln":
            text = text.replace('"AuthType": "NONE"', '"AuthType": "AWS_IAM"')  # P4 quietly fixed
        (labs / f"{name}.json").write_text(text, encoding="utf-8")
    assert (
        script("e1_recall").main(
            ["--snapshots", str(labs), "--out", str(tmp_path / "o"), "--metrics", "none"]
        )
        == 1
    )
    assert "11 of 12" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [["--key", "nope.yaml"], ["--snapshots", "no-such-folder"]],
)
def test_e1_refuses_bad_input_with_exit_code_2(tmp_path, capsys, args):
    assert script("e1_recall").main([*args, "--out", str(tmp_path), "--metrics", "none"]) == 2
    assert "e1: error" in capsys.readouterr().err


def test_e2_runs_on_probe_and_result_files(tmp_path, capsys):
    snapshot = load_snapshot(VULN)
    probes = generate_probes(snapshot, count=300)
    write_probes(tmp_path / "probes.json", probes)
    write_results(tmp_path / "results.json", perfect_results(probes, IamEvaluator(snapshot)))
    table = tmp_path / "m.csv"
    code = script("e2_evaluator").main(
        [
            "--source",
            str(VULN),
            "--probes",
            str(tmp_path / "probes.json"),
            "--results",
            str(tmp_path / "results.json"),
            "--out",
            str(tmp_path / "o"),
            "--metrics",
            str(table),
        ]
    )
    assert code == 0 and "agreement" in capsys.readouterr().out.lower()
    assert (
        metrics_rows(table)["M3"]["status"] == "target met"
        and "300 probes" in metrics_rows(table)["M3"]["note"]
    )
    assert (tmp_path / "o" / "e2_causes.svg").exists() and (tmp_path / "o" / "e2_disagreements.csv").exists()


def test_e2_without_the_simulators_answers_is_an_error(tmp_path, capsys):
    code = script("e2_evaluator").main(
        [
            "--source",
            str(VULN),
            "--probes",
            "p.json",
            "--results",
            "r.json",
            "--metrics",
            "none",
            "--out",
            str(tmp_path),
        ]
    )
    assert code == 2 and "e2: error" in capsys.readouterr().err


def test_e3_runs_on_a_truth_file_and_the_resolvers_paths(tmp_path, capsys):
    good = path("p-1", {SSH: confirmed("evt-1"), ATTACH: unknown(), USES: unknown()}, confirmed("evt-1"))
    (tmp_path / "t.json").write_text(json.dumps(truth()), encoding="utf-8")
    (tmp_path / "a.json").write_text(json.dumps([good.model_dump(mode="json")]), encoding="utf-8")
    table = tmp_path / "m.csv"
    code = script("e3_provenance").main(
        [
            "--truth",
            str(tmp_path / "t.json"),
            "--annotated",
            str(tmp_path / "a.json"),
            "--out",
            str(tmp_path / "o"),
            "--metrics",
            str(table),
        ]
    )
    assert code == 0 and "M5: 100.0%" in capsys.readouterr().out
    rows = metrics_rows(table)
    assert rows["M5"]["status"] == "target met" and rows["M4"]["status"] == "measured"
    (tmp_path / "bad.json").write_text("[]", encoding="utf-8")
    assert (
        script("e3_provenance").main(
            [
                "--truth",
                str(tmp_path / "bad.json"),
                "--annotated",
                str(tmp_path / "a.json"),
                "--metrics",
                "none",
                "--out",
                str(tmp_path),
            ]
        )
        == 2
    )


def test_e7_runs_with_the_offline_stand_in_and_marks_it_in_the_table(tmp_path, capsys):
    table = tmp_path / "m.csv"
    code = script("e7_agent").main(
        ["--out", str(tmp_path / "o"), "--metrics", str(table), "--paths", "path-86003668"]
    )
    out = capsys.readouterr().out
    assert code == 0 and "provider: offline stand-in" in out and "M12: 0 of" in out
    rows = metrics_rows(table)
    assert "not a model" in rows["M11"]["basis"] and rows["M12"]["status"] == "target met"
    assert {p.name for p in (tmp_path / "o").iterdir()} == {
        "e7_paths.csv",
        "e7_injection.csv",
        "e7_attempts.svg",
    }


def test_e7_needs_a_model_name_for_a_real_provider(tmp_path, capsys):
    assert script("e7_agent").main(["--provider", "ollama", "--out", str(tmp_path), "--metrics", "none"]) == 2
    assert "--model is needed" in capsys.readouterr().err


def test_e9_alerts_prints_both_rankings(tmp_path, capsys):
    table = tmp_path / "m.csv"
    assert script("e9_alerts").main(["--out", str(tmp_path / "o"), "--metrics", str(table)]) == 0
    out = capsys.readouterr().out
    assert "23 alerts, 3 on the attack path" in out and "path-aware 20.0%" in out
    row = metrics_rows(table)["M13"]
    assert row["status"] == "target met" and "Offline mix is constructed" in row["note"]


def test_the_scale_script_marks_predictions(tmp_path, capsys):
    table = tmp_path / "m.csv"
    code = script("e9_scale").main(
        [
            "--ladder",
            "60",
            "120",
            "--targets",
            "1000",
            "10000",
            "--budget",
            "60",
            "--out",
            str(tmp_path / "o"),
            "--metrics",
            str(table),
        ]
    )
    out = capsys.readouterr().out
    assert code == 0 and "(predicted)" in out and "(measured)" in out and "nodes^" in out
    row = metrics_rows(table)["M14"]
    assert "(predicted)" in row["result"] and "extrapolated" in row["note"]
    assert "stroke-dasharray" in (tmp_path / "o" / "e9_scale.svg").read_text(encoding="utf-8")


def test_the_sensitivity_script_lists_what_changes_the_top_five(tmp_path, capsys):
    assert script("sensitivity").main(["--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "24 variations" in out and "exposure.internet" in out
    assert (tmp_path / "sensitivity.csv").exists() and (tmp_path / "sensitivity.svg").exists()
