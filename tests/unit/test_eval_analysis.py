"""Weight sensitivity, alert ranking (M13), scale (M14), charts and the metrics table."""

import csv
import json
from types import SimpleNamespace

import pytest

from pathtrace.cli import _read_events
from pathtrace.detect.context import Context
from pathtrace.detect.rules import load_rules
from pathtrace.evaluation import answer_key, charts, e9_rank, e9_scale, metrics, outputs, sensitivity, synth
from pathtrace.normalise import load_snapshot
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Severity

KEY = answer_key.load(outputs.KEY)
BASE = load_snapshot(outputs.DEMO / "snapshots" / "vuln.json")
DETECTIONS = outputs.REPO / "data" / "fixtures" / "detections"


@pytest.fixture(scope="module")
def lab():
    engine = AttackPathEngine(assumed_breach=KEY.assumed_breach)
    graph = engine.build(BASE)
    return graph, engine.find_paths(graph)


@pytest.fixture(scope="module")
def correlated(lab):
    graph, paths = lab
    attack = _read_events([str(outputs.DEMO / "events" / "vuln.json")])
    noise = _read_events([str(p) for p in sorted(DETECTIONS.glob("PT-D*.positive.json"))])
    ctx = Context.from_dict(json.loads((outputs.DEMO / "context.json").read_text(encoding="utf-8")))
    noise_ctx = Context.from_dict(json.loads((DETECTIONS / "context.json").read_text(encoding="utf-8")))
    joined, after = e9_rank.detect_and_correlate(
        load_rules(),
        [e9_rank.Batch(attack, ctx), e9_rank.Batch(noise, noise_ctx)],
        paths,
        graph,
        otx_dir=outputs.DEMO / "otx",
    )
    return joined, after, {e.event_id for e in attack}


# ---------- sensitivity ----------


def test_the_copy_of_the_formula_gives_every_path_the_score_the_engine_gave_it(lab):
    graph, paths = lab
    default = sensitivity.Weights()
    assert len(paths) == 24
    assert all(sensitivity.rescore(p, graph, default) == p.score for p in paths)


def test_the_copy_also_matches_after_the_re_score_by_alerts(lab, correlated):
    graph, _ = lab
    _, after, _ = correlated
    assert any(p.factors.O > 0 for p in after)
    assert all(sensitivity.rescore(p, graph, sensitivity.Weights()) == p.score for p in after)


def test_scaling_one_weight_changes_only_that_weight():
    w = sensitivity.Weights()
    s = w.scaled("exposure.internet", 0.5)
    assert s.exposure["internet"] == 0.5 and s.exposure["external"] == w.exposure["external"]
    assert s.privilege == w.privilege and w.exposure["internet"] == 1.0  # the original is untouched
    assert w.scaled("hop_penalty", 1.5).hop_penalty == pytest.approx(0.225)
    assert len(w.names()) == 3 + 3 + 3 + 3
    for bad in ("exposure.nope", "mystery", "mystery.x"):
        with pytest.raises(KeyError):
            w.scaled(bad, 2.0)


def test_a_weight_that_dominates_changes_the_ranking(lab):
    graph, paths = lab
    base = sensitivity.ranking(paths, graph, sensitivity.Weights())
    heavy = sensitivity.ranking(paths, graph, sensitivity.Weights().scaled("hop_penalty", 40))
    assert [p for p, _ in base] != [p for p, _ in heavy]
    assert base[0][1] >= base[-1][1]  # sorted, highest first


def test_the_sensitivity_run_covers_every_weight_both_ways(lab):
    graph, paths = lab
    result = sensitivity.run_sensitivity(paths, graph)
    assert len(result.variations) == 24 and {v.factor for v in result.variations} == {0.5, 1.5}
    assert len(result.baseline) == 24 and result.min_tau <= 1.0
    changed = {v.weight for v in result.top_set_changes}
    assert "exposure.internet" in changed  # the top five are not a stable set
    assert not result.stable
    assert len(sensitivity.rows(result)) == 24


def test_a_single_path_cannot_change_rank(lab):
    graph, paths = lab
    result = sensitivity.run_sensitivity(paths[:1], graph)
    assert result.stable and result.min_tau == 1.0


def test_kendall_tau():
    assert sensitivity.kendall_tau(list("abcd"), list("abcd")) == 1.0
    assert sensitivity.kendall_tau(list("abcd"), list("dcba")) == -1.0
    assert sensitivity.kendall_tau(list("abcd"), list("abdc")) == pytest.approx(2 / 3)
    assert sensitivity.kendall_tau(["a"], ["a"]) == 1.0


# ---------- alert ranking (M13) ----------


def test_the_path_aware_ranking_puts_the_alert_on_the_attack_first(correlated):
    joined, after, truth = correlated
    result = e9_rank.rank_alerts(joined, after, truth)
    assert len(result.alerts) == 23 and result.truth_total == 3
    assert result.aware[0].on_path_truth and result.aware[0].rule_id == "PT-D10"
    assert result.aware_share == pytest.approx(0.2) and result.path_aware_wins is True
    assert result.raw_expected_share < result.aware_share


def test_the_raw_ranking_orders_by_the_severity_the_rule_gave(correlated):
    joined, after, truth = correlated
    raw = e9_rank.rank_alerts(joined, after, truth).raw
    ranks = [a.raw_key for a in raw]
    assert ranks == sorted(ranks, reverse=True) and raw[0].correlated.original_severity is Severity.CRITICAL


def test_link_precision_and_recall_are_judged_against_the_truth_not_the_links(correlated):
    joined, after, truth = correlated
    r = e9_rank.rank_alerts(joined, after, truth)
    assert r.link_precision == pytest.approx(0.5) and r.link_recall == pytest.approx(1 / 3)
    nothing = e9_rank.rank_alerts(joined, after, set())
    assert nothing.truth_total == 0 and nothing.link_recall is None and nothing.raw_share == 0.0


def test_the_expected_share_under_random_ties():
    def item(severity, truth):
        c = SimpleNamespace(original_severity=severity)
        return e9_rank.RankedAlert(c, truth, None, False)  # type: ignore[arg-type]

    high = [item(Severity.HIGH, t) for t in (True, False, False, False)]
    low = [item(Severity.LOW, True) for _ in range(3)]
    # top 2 are both from the four HIGH alerts, one of which is true: 2 * 1/4 / 2
    assert e9_rank.expected_share([*high, *low], 2) == pytest.approx(0.25)
    # top 5 take all four HIGH (1 true) and one of three LOW (all true): (1 + 1) / 5
    assert e9_rank.expected_share([*high, *low], 5) == pytest.approx(0.4)
    assert e9_rank.expected_share([], 10) is None


def test_the_ranking_rows_list_both_ranks(correlated):
    joined, after, truth = correlated
    rows = e9_rank.ranking_rows(e9_rank.rank_alerts(joined, after, truth))
    assert len(rows) == 23 and rows[0]["path_aware_rank"] == 1
    assert sorted(r["raw_rank"] for r in rows) == list(range(1, 24))


# ---------- the scale generator and the fit (M14) ----------


def test_the_scaled_account_adds_units_and_keeps_the_lab_paths():
    snap = synth.scaled_snapshot(BASE, 20)
    engine = AttackPathEngine(assumed_breach=KEY.assumed_breach)
    graph = engine.build(snap)
    paths = engine.find_paths(graph)
    base_graph = AttackPathEngine(assumed_breach=KEY.assumed_breach).build(BASE)
    assert 80 <= len(graph.nodes) - len(base_graph.nodes) <= 90  # about 4 nodes a unit
    assert len(paths) > 24 and all(
        "not in the snapshot" in w for w in engine.warnings
    )  # decoy names are in nearmiss
    lab_paths = {
        p.path_id for p in AttackPathEngine(assumed_breach=KEY.assumed_breach).find_paths(base_graph)
    }
    assert lab_paths <= {p.path_id for p in paths}  # nothing the lab had was lost


def test_every_twentieth_unit_is_open_to_the_internet_and_the_rest_are_not():
    snap = synth.scaled_snapshot(BASE, 40)
    instances = [i for i in snap.services["ec2_vpc"]["instances"] if i["InstanceId"].startswith("i-0000")]
    assert sum(bool(i["PublicIpAddress"]) for i in instances) == 2 and len(instances) == 40
    quiet = synth.scaled_snapshot(BASE, 40, exposed_every=0)
    assert not any(
        i["PublicIpAddress"]
        for i in quiet.services["ec2_vpc"]["instances"]
        if i["InstanceId"].startswith("i-0000")
    )


def test_scaling_is_deterministic_and_does_not_change_the_base():
    before = BASE.model_dump_json()
    a, b = synth.scaled_snapshot(BASE, 5), synth.scaled_snapshot(BASE, 5)
    assert a.model_dump_json() == b.model_dump_json() and BASE.model_dump_json() == before
    assert synth.scaled_snapshot(BASE, 0).model_dump_json() == before
    with pytest.raises(ValueError, match="negative"):
        synth.scaled_snapshot(BASE, -1)


def test_unit_names_cannot_clash_with_the_labs():
    snap = synth.scaled_snapshot(BASE, 3)
    roles = [r["RoleName"] for r in snap.services["iam"]["authorization_details"]["RoleDetailList"]]
    assert len(roles) == len(set(roles)) and sum(r.startswith("unit-") for r in roles) == 3


def test_the_power_law_fit_recovers_an_exact_law():
    xs = [100.0, 200.0, 400.0, 800.0]
    fit = e9_scale.fit_power_law(xs, [3e-6 * x**2 for x in xs])
    assert fit is not None and fit.b == pytest.approx(2.0) and fit.a == pytest.approx(3e-6)
    assert fit.predict(10_000) == pytest.approx(300.0)
    assert (
        e9_scale.fit_power_law([100.0], [1.0]) is None
        and e9_scale.fit_power_law([5.0, 5.0], [1.0, 2.0]) is None
    )
    assert e9_scale.fit_power_law([1.0, 2.0], [0.0, 0.0]) is None


def test_a_small_scale_run_measures_and_predicts():
    result = e9_scale.run_scale(
        BASE, KEY.assumed_breach, ladder=(60, 120), targets=(1_000, 10_000), budget_s=60
    )
    assert [p.kind for p in result.measured] == ["measured"] * len(result.measured) and len(
        result.measured
    ) >= 3
    assert result.measured[0].units == 0 and result.nodes_per_unit == pytest.approx(4.1, abs=0.5)
    assert [p.nodes for p in result.predicted] == [1_000, 10_000]
    assert all(p.kind == "predicted" and p.edges is None for p in result.predicted)
    assert result.predicted[1].total_s > result.predicted[0].total_s > 0
    assert result.build_fit and result.build_fit.b > 1.0  # the build grows faster than the account
    rows = e9_scale.rows(result)
    assert rows[-1]["kind"] == "predicted" and rows[0]["paths"] == 24


def test_a_size_that_is_already_measured_is_not_predicted():
    result = e9_scale.run_scale(BASE, KEY.assumed_breach, ladder=(100, 130), targets=(130,), budget_s=60)
    assert result.predicted == []


def test_durations_are_written_for_a_reader():
    assert e9_scale.human(2.34) == "2.3 s" and e9_scale.human(600) == "10 min"
    assert e9_scale.human(7200) == "2.0 h" and e9_scale.human(86400 * 6) == "6 days"


# ---------- charts ----------


def test_a_bar_chart_has_a_bar_a_label_and_a_target_line():
    svg = charts.bar_chart("Recall", ["paths", "findings"], [1.0, 0.5], ylabel="share", target=1.0, ymax=1.1)
    assert svg.startswith("<svg") and svg.rstrip().endswith("</svg>")
    assert svg.count("<rect") == 1 + 2 and "target 1" in svg and "stroke-dasharray" in svg
    assert "<script" not in svg


def test_hostile_text_in_a_chart_is_escaped():
    svg = charts.bar_chart('x"><script>alert(1)</script>', ["<b>a</b>"], [1.0], ylabel="&")
    assert "<script" not in svg and "&lt;script&gt;" in svg and "&lt;b&gt;" in svg and "&amp;" in svg


def test_a_grouped_chart_has_a_legend_and_a_line_chart_a_log_axis():
    grouped = charts.grouped_bar_chart("t", ["a", "b"], {"baseline": [1, 2], "agent": [2, 3]})
    assert "baseline" in grouped and "agent" in grouped and grouped.count("<rect") == 1 + 4 + 2
    line = charts.line_chart(
        "scale",
        {"measured": [(100, 1.0), (1000, 100.0)], "predicted": [(1000, 100.0), (10000, 1e4)]},
        log_x=True,
        log_y=True,
        dashed=["predicted"],
    )
    assert line.count("<polyline") == 2 and "stroke-dasharray" in line and "10,000" in line
    with pytest.raises(ValueError, match="at least one point"):
        charts.line_chart("empty", {"x": []})


def test_an_empty_bar_chart_and_all_zero_values_still_draw():
    assert "<svg" in charts.bar_chart("none", [], [])
    assert "<svg" in charts.bar_chart("zero", ["a"], [0.0])


# ---------- the metrics table ----------


def test_the_table_has_all_fifteen_metrics_and_keeps_rows_it_did_not_write(tmp_path):
    path = tmp_path / "metrics.csv"
    metrics.update(path, [metrics.MetricRow("M6", "92%", "target met", "real lab", "N9 run")])
    metrics.update(
        path, [metrics.MetricRow("M1", "12/12", "target met", "synthetic lab", "eval/e1_recall.py")]
    )
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    assert [r["id"] for r in rows] == [f"M{n}" for n in range(1, 16)]
    by = {r["id"]: r for r in rows}
    assert by["M6"]["result"] == "92%" and by["M6"]["basis"] == "real lab"  # another writer's row survives
    assert by["M1"]["result"] == "12/12" and by["M3"]["status"] == "not measured"
    assert by["M12"]["target"] == "0 changes in 8 cases"
    metrics.update(
        path, [metrics.MetricRow("M1", "11/12", "target missed", "synthetic lab", "eval/e1_recall.py")]
    )
    assert {r["id"]: r for r in csv.DictReader(path.open(encoding="utf-8"))}["M1"]["result"] == "11/12"


def test_a_metric_row_is_checked():
    with pytest.raises(ValueError, match="unknown metric"):
        metrics.MetricRow("M99", "", "measured", "", "")
    with pytest.raises(ValueError, match="status"):
        metrics.MetricRow("M1", "", "great", "", "")
    assert (
        metrics.percent(0.8766, 1) == "87.7%"
        and metrics.percent(None) == "n/a"
        and metrics.percent(1.0) == "100%"
    )


def test_reading_a_missing_or_foreign_file_gives_nothing(tmp_path):
    assert metrics.read(tmp_path / "none.csv") == {}
    (tmp_path / "other.csv").write_text("id,metric\nX1,y\nM2,z\n", encoding="utf-8")
    assert list(metrics.read(tmp_path / "other.csv")) == ["M2"]


def test_writing_the_outputs_makes_the_folders(tmp_path):
    outputs.write_csv(tmp_path / "a" / "b.csv", [{"x": 1, "y": "é"}])
    outputs.write_text(tmp_path / "a" / "c.txt", "hi")
    assert (tmp_path / "a" / "b.csv").read_text(encoding="utf-8").splitlines() == ["x,y", "1,é"]


def test_a_target_in_an_old_file_is_refreshed_but_its_result_is_kept(tmp_path):
    path = tmp_path / "metrics.csv"
    path.write_text(
        "id,metric,target,result,status,basis,source,note\n"
        "M8,Old name,old target,41 s,measured,real lab,N9,kept\n",
        encoding="utf-8",
    )
    metrics.update(path, [])
    row = {r["id"]: r for r in csv.DictReader(path.open(encoding="utf-8"))}["M8"]
    assert (
        row["target"].endswith("regional and IAM events reported separately")
        and row["metric"] == "MTTD and MTTR"
    )
    assert (row["result"], row["status"], row["basis"], row["note"]) == (
        "41 s",
        "measured",
        "real lab",
        "kept",
    )
