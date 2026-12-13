"""`pathtrace probes` and `pathtrace crosscheck`. (`simulate` calls AWS and is covered through its runner.)"""

import json
import pathlib

from pathtrace.cli import main
from pathtrace.iam_eval import IamEvaluator
from pathtrace.iam_eval.crosscheck import SimulatorResult, write_results
from pathtrace.iam_eval.probes import read_probes
from pathtrace.normalise import load_snapshot
from pathtrace.schemas import Decision

P6 = str(pathlib.Path(__file__).resolve().parents[2] / "data" / "fixtures" / "handmade" / "p6.json")
D1 = str(pathlib.Path(__file__).resolve().parents[2] / "data" / "fixtures" / "handmade" / "d1.json")
LABEL = {
    Decision.ALLOW: "allowed",
    Decision.EXPLICIT_DENY: "explicitDeny",
    Decision.IMPLICIT_DENY: "implicitDeny",
}


def make_probes(tmp_path, count=60):
    out = tmp_path / "probes.json"
    assert main(["probes", "--from", P6, "--out", str(out), "--count", str(count)]) == 0
    return out


def answers(snapshot_path, probes_path, wrong=0):
    evaluator = IamEvaluator(load_snapshot(snapshot_path))
    probes, context = read_probes(probes_path)
    results = []
    for probe in probes:
        decision = evaluator.explain(
            probe.principal,
            probe.action,
            probe.resource,
            context,
            use_resource_policy=probe.resource_policy is not None,
        ).decision
        label = LABEL.get(decision, "implicitDeny")
        if wrong and label == "allowed":
            label, wrong = "implicitDeny", wrong - 1
        results.append(SimulatorResult(probe.id, label))
    return results


def test_probes_writes_a_file_the_runner_can_read(tmp_path, capsys):
    out = make_probes(tmp_path)
    assert "Wrote 60 probes" in capsys.readouterr().out
    probes, context = read_probes(out)
    assert len(probes) == 60
    assert "aws:SecureTransport" in context


def test_probes_warns_when_the_snapshot_cannot_supply_enough(tmp_path, capsys):
    assert main(["probes", "--from", D1, "--out", str(tmp_path / "p.json")]) == 0
    captured = capsys.readouterr()
    assert "Wrote 0 probes" in captured.out
    assert "supports only 0 of 300" in captured.err


def test_probes_with_a_bad_snapshot_is_an_error(tmp_path, capsys):
    assert main(["probes", "--from", "missing.json", "--out", str(tmp_path / "p.json")]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_crosscheck_passes_when_the_engines_agree(tmp_path, capsys):
    probes = make_probes(tmp_path, 200)
    results = tmp_path / "results.json"
    write_results(results, answers(P6, probes))
    csv_path = tmp_path / "m3.csv"
    capsys.readouterr()
    assert (
        main(
            [
                "crosscheck",
                "--from",
                P6,
                "--probes",
                str(probes),
                "--results",
                str(results),
                "--csv",
                str(csv_path),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "100.0%" in out and "meets the 95% target" in out
    assert csv_path.read_text(encoding="utf-8").count("\n") == 1  # header only: no disagreements


def test_crosscheck_exits_1_below_the_target_and_lists_the_disagreements(tmp_path, capsys):
    probes = make_probes(tmp_path, 200)
    results = tmp_path / "results.json"
    write_results(results, answers(P6, probes, wrong=15))
    csv_path = tmp_path / "m3.csv"
    capsys.readouterr()
    assert (
        main(
            [
                "crosscheck",
                "--from",
                P6,
                "--probes",
                str(probes),
                "--results",
                str(results),
                "--csv",
                str(csv_path),
            ]
        )
        == 1
    )
    out = capsys.readouterr().out
    assert "below" in out and "15 disagreements" in out
    assert len(csv_path.read_text(encoding="utf-8").splitlines()) == 16


def test_crosscheck_with_a_bad_file_is_an_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"version": 99}), encoding="utf-8")
    assert main(["crosscheck", "--from", P6, "--probes", str(bad), "--results", str(bad)]) == 2
    assert "version" in capsys.readouterr().err
