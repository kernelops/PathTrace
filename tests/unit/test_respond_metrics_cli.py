"""MTTD and MTTR, the export for the dashboard, undo, and the `pathtrace respond` commands (phase N6)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from moto import mock_aws

from pathtrace import cli
from pathtrace.dashboard.inputs import load_responses
from pathtrace.detect.runtime import load_compiled
from pathtrace.respond import metrics, runtime
from pathtrace.respond.export import export_runs
from pathtrace.respond.undo import undo
from tests.fakes.fake_response_plane import Clock, Plane
from tests.unit.test_respond_remediations import live_rules
from tests.unit.test_respond_workflow import open_group, run_workflow, start, switch

COMPILED = load_compiled("infra/response/detections.json")
T0 = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def run(mode="auto", delivery="regional", mttd=10.0, mttr=20.0, **extra):
    stamp = lambda s: (T0 + timedelta(seconds=s)).isoformat().replace("+00:00", "Z")  # noqa: E731
    base = {
        "run_id": f"run-{mttd}-{mttr}-{mode}",
        "rule_id": "PT-D03",
        "severity": "high",
        "resource": "sg-1",
        "action": "revoke_sg_rule",
        "mode": mode,
        "status": "done",
        "delivery": delivery,
        "t0": stamp(0),
        "t2": stamp(mttd),
        "t4": stamp(mttr) if mttr is not None else None,
    }
    return {k: v for k, v in (base | extra).items() if v is not None}


# ---------- statistics ----------


def test_the_95th_percentile_of_ten_runs_is_the_slowest_one():
    rows = metrics.summarise([run(mttd=float(n), mttr=float(n * 2)) for n in range(1, 11)])
    stats = rows[0]["mttd"]
    assert (stats["n"], stats["max"], stats["p95"], stats["median"], stats["mean"]) == (
        10,
        10.0,
        10.0,
        5.5,
        5.5,
    )
    assert rows[0]["mttr"]["p95"] == 20.0


def test_runs_are_grouped_by_delivery_and_mode_and_never_mixed():
    rows = metrics.summarise(
        [run(), run(mttd=5.0, mttr=9.0), run(delivery="global", mttd=300.0, mttr=320.0), run(mode="human")]
    )
    keys = [(r["delivery"], r["mode"], r["runs"]) for r in rows]
    assert keys == [("global", "auto", 1), ("regional", "auto", 2), ("regional", "human", 1)]


def test_a_run_with_no_t4_counts_for_mttd_only_and_replays_for_nothing():
    rows = metrics.summarise([run(mttr=None), run(mttd=30.0, mttr=None), run(replay=True)])
    assert "mttr" not in rows[0] and rows[0]["mttd"]["n"] == 2
    assert metrics.summarise([run(replay=True)]) == []
    assert metrics.summarise([]) == []


def test_the_table_marks_whether_the_two_minute_aim_is_met():
    ok = metrics.format_summary(metrics.summarise([run(mttd=30.0, mttr=60.0)]))
    slow = metrics.format_summary(metrics.summarise([run(mttd=30.0, mttr=130.0)]))
    assert "REGIONAL".lower() in ok and ok.count("not met") == 0
    assert slow.splitlines()[-1].endswith("not met") and slow.splitlines()[-2].endswith("met")
    assert metrics.format_summary([]) == "no measured runs"


# ---------- CloudWatch ----------


@pytest.fixture
def plane():
    with mock_aws():
        built = Plane.build(COMPILED, clock=Clock(tick=0.5))
        yield built
        runtime.set_runtime(None)


def sent_to_cloudwatch(plane, monkeypatch):
    """Everything put_metric_data is asked to store, as (name, dimensions, value, unit)."""
    client = plane.aws.client("cloudwatch")
    sent = []
    real = client.put_metric_data

    def spy(**kwargs):
        for datum in kwargs["MetricData"]:
            dims = tuple((d["Name"], d["Value"]) for d in datum["Dimensions"])
            sent.append((kwargs["Namespace"], datum["MetricName"], dims, datum["Value"], datum["Unit"]))
        return real(**kwargs)

    monkeypatch.setattr(client, "put_metric_data", spy)
    return sent


def test_mttd_and_mttr_are_published_with_and_without_dimensions(plane, monkeypatch):
    sent = sent_to_cloudwatch(plane, monkeypatch)
    assert metrics.publish(plane.aws, run(mttd=7.0, mttr=19.0)) == ["MTTD", "MTTR"]
    by = (("Mode", "auto"), ("Delivery", "regional"))
    assert sorted(sent) == sorted(
        [
            ("PathTrace/Response", "MTTD", by, 7.0, "Seconds"),
            ("PathTrace/Response", "MTTD", (), 7.0, "Seconds"),
            ("PathTrace/Response", "MTTR", by, 19.0, "Seconds"),
            ("PathTrace/Response", "MTTR", (), 19.0, "Seconds"),
        ]
    )
    stored = plane.aws.client("cloudwatch").list_metrics(Namespace="PathTrace/Response")["Metrics"]
    assert {m["MetricName"] for m in stored} == {"MTTD", "MTTR"}


def test_a_run_that_was_not_measured_or_was_replayed_publishes_nothing(plane):
    unmeasured = run()
    unmeasured.pop("t2"), unmeasured.pop("t4")
    assert metrics.publish(plane.aws, run(replay=True)) == []
    assert metrics.publish(plane.aws, unmeasured) == []
    assert metrics.publish(plane.aws, run(mttr=None)) == ["MTTD"]


def test_a_counter_is_published_with_its_dimension(plane, monkeypatch):
    sent = sent_to_cloudwatch(plane, monkeypatch)
    metrics.count(plane.aws, "RulesSkipped", Rule="PT-D10")
    assert sent == [("PathTrace/Response", "RulesSkipped", (("Rule", "PT-D10"),), 1.0, "Count")]


# ---------- export and undo ----------


def test_the_export_is_what_the_dashboard_loads(plane, tmp_path):
    switch(plane, "true")
    _, _, body = open_group(plane)
    run_workflow(plane, start(plane, body))
    _, _, waiting = open_group(plane, name="g2")
    started = start(plane, waiting)  # a run that has not been closed yet
    exported = export_runs(plane.rt.store)
    assert len(exported.runs) == 1 and exported.in_progress == 1 and exported.invalid == []
    target = tmp_path / "responses.json"
    target.write_text(json.dumps(exported.document()), encoding="utf-8")
    loaded = load_responses(target)
    assert (
        loaded.runs[0].status == "done"
        and loaded.runs[0].mttd is not None
        and loaded.runs[0].mttr is not None
    )
    assert loaded.runs[0].undo["steps"][0]["op"] == "sg.revoke_ingress" and started["run"]["run_id"]


def test_undoing_a_run_puts_the_rule_back_marks_it_undone_and_works_once(plane):
    switch(plane, "true")
    group, _, body = open_group(plane)
    state = start(plane, body)
    run_workflow(plane, state)
    assert live_rules(plane, group) == []
    done = undo(plane.aws, plane.rt.store, state["run"]["run_id"])
    assert done == ["sg.revoke_ingress"] and len(live_rules(plane, group)) == 1
    assert plane.rt.store.get_run(state["run"]["key"])["status"] == "undone"
    with pytest.raises(ValueError, match="already undone"):
        undo(plane.aws, plane.rt.store, state["run"]["run_id"])


def test_undoing_a_run_that_changed_nothing_says_so(plane):
    with pytest.raises(LookupError, match="no undo record"):
        undo(plane.aws, plane.rt.store, "run-000000000000000000000000")


# ---------- the commands ----------


def write_runs(tmp_path, runs):
    path = tmp_path / "responses.json"
    path.write_text(json.dumps({"runs": runs}), encoding="utf-8")
    return str(path)


def test_summary_prints_the_table_or_json_from_a_responses_file(tmp_path, capsys):
    source = write_runs(tmp_path, [run(), run(delivery="global", mttd=200.0, mttr=210.0)])
    assert cli.main(["respond", "summary", "--from", source]) == 0
    out = capsys.readouterr().out
    assert "regional" in out and "global" in out and "MTTD" in out and "MTTR" in out
    assert cli.main(["respond", "summary", "--from", source, "--format", "json"]) == 0
    assert [r["delivery"] for r in json.loads(capsys.readouterr().out)] == ["global", "regional"]


def test_summary_of_a_missing_file_is_a_clean_error(tmp_path, capsys):
    assert cli.main(["respond", "summary", "--from", str(tmp_path / "nope.json")]) == 2
    assert "pathtrace: error:" in capsys.readouterr().err


def test_the_template_command_checks_the_committed_template_and_rewrites_a_stale_one(tmp_path, capsys):
    assert cli.main(["respond", "template", "--check"]) == 0
    stale = tmp_path / "template.yaml"
    original = open("infra/response/template.yaml", encoding="utf-8").read()
    stale.write_text(original.replace("RulePTD03:", "RuleOLD:"), encoding="utf-8")
    assert cli.main(["respond", "template", "--check", "--template", str(stale)]) == 1
    assert "out of date" in capsys.readouterr().err
    assert cli.main(["respond", "template", "--template", str(stale)]) == 0
    assert (
        stale.read_text(encoding="utf-8") == original
        and cli.main(["respond", "template", "--check", "--template", str(stale)]) == 0
    )


def test_the_template_command_refuses_a_file_without_the_markers(tmp_path, capsys):
    bare = tmp_path / "t.yaml"
    bare.write_text("Resources: {}\n", encoding="utf-8")
    assert cli.main(["respond", "template", "--template", str(bare)]) == 2
    assert "no block between the markers" in capsys.readouterr().err


def test_upload_export_and_undo_run_against_the_table(plane, tmp_path, monkeypatch, capsys):
    from tests.unit.correlate_cases import p1

    monkeypatch.setattr(cli, "_respond_aws", lambda args: (plane.aws, plane.rt.store))
    index = tmp_path / "index.json"
    index.write_text(json.dumps(p1()[2].to_dict()), encoding="utf-8")
    context = tmp_path / "context.json"
    context.write_text(json.dumps({"account_id": "111122223333"}), encoding="utf-8")
    assert (
        cli.main(["respond", "upload", "--index", str(index), "--context", str(context), "--scan", "s1"]) == 0
    )
    assert "Uploaded 1 paths as s1" in capsys.readouterr().out
    assert plane.rt.path_index() is not None and plane.rt.context().account_id == "111122223333"

    switch(plane, "true")
    group, _, body = open_group(plane)
    state = start(plane, body)
    run_workflow(plane, state)
    out = tmp_path / "responses.json"
    assert cli.main(["respond", "export", "--out", str(out)]) == 0
    assert len(load_responses(out).runs) == 1
    assert cli.main(["respond", "undo", state["run"]["run_id"]]) == 0
    assert len(live_rules(plane, group)) == 1 and "Undone: sg.revoke_ingress" in capsys.readouterr().out
    assert cli.main(["respond", "undo", state["run"]["run_id"]]) == 2
    assert "already undone" in capsys.readouterr().err


def test_upload_refuses_a_file_the_lambda_could_not_read(plane, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_respond_aws", lambda args: (plane.aws, plane.rt.store))
    bad = tmp_path / "index.json"
    bad.write_text(json.dumps({"version": 99, "paths": [], "nodes": {}}), encoding="utf-8")
    assert cli.main(["respond", "upload", "--index", str(bad)]) == 2
    assert "unsupported path index version" in capsys.readouterr().err
    assert plane.rt.store.get_paths() is None
