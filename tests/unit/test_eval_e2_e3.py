"""Experiments E2 (evaluator against the simulator, M3) and E3 (provenance, M4 and M5)."""

import json
from datetime import UTC, datetime

import pytest

from pathtrace.evaluation import e2, e3, outputs
from pathtrace.iam_eval import IamEvaluator
from pathtrace.iam_eval.crosscheck import SimulatorResult
from pathtrace.iam_eval.probes import generate_probes
from pathtrace.normalise import load_snapshot
from pathtrace.schemas import Edge, EdgeRef, Factors, Provenance
from pathtrace.schemas import Path as AttackPath
from tests.unit.test_iam_crosscheck import perfect_results

LAB = load_snapshot(outputs.DEMO / "snapshots" / "vuln.json")


# ---------- E2 ----------


@pytest.fixture(scope="module")
def probes():
    return generate_probes(LAB, count=300)


def test_full_agreement_on_300_probes_meets_the_target(probes):
    results = perfect_results(probes, IamEvaluator(LAB))
    result = e2.run_e2(LAB, probes, results)
    assert result.probes == 300 and result.enough and result.agreement == 1.0 and result.meets_target
    assert result.principals > 5 and result.actions > 5 and sum(result.by_kind.values()) == 300


def test_disagreements_are_counted_by_cause_and_can_miss_the_target(probes):
    results = perfect_results(probes, IamEvaluator(LAB))
    flipped = []
    for r in results[:40]:
        other = "implicitDeny" if r.decision == "allowed" else "allowed"
        flipped.append(SimulatorResult(r.id, other))
    result = e2.run_e2(LAB, probes, flipped + results[40:])
    assert result.check.disagree > 0 and result.agreement < 0.95 and not result.meets_target
    assert sum(r["count"] for r in e2.cause_rows(result)) == result.check.disagree  # type: ignore[misc]


def test_fewer_than_300_probes_cannot_meet_the_target(probes):
    few = probes[:50]
    result = e2.run_e2(LAB, few, perfect_results(few, IamEvaluator(LAB)))
    assert result.agreement == 1.0 and not result.enough and not result.meets_target


def test_probes_without_an_answer_are_not_run_and_not_scored(probes):
    result = e2.run_e2(LAB, probes, [])
    assert result.check.not_run == 300 and result.agreement is None
    measures = {r["measure"]: r["value"] for r in e2.summary_rows(result)}
    assert measures["probes"] == 300 and measures["agreement"] == ""


# ---------- E3 ----------

T0 = datetime(2026, 12, 2, 14, 7, 11, tzinfo=UTC)
SSH = EdgeRef(src="internet", dst="sg:pt-web", type="reaches", key="tcp/22")
ATTACH = EdgeRef(src="sg:pt-web", dst="ec2:web-server", type="attached-to", key="shell")
USES = EdgeRef(src="ec2:web-server", dst="role:web-role", type="uses", key=None)


def confirmed(event_id: str) -> Provenance:
    return Provenance(
        confidence="confirmed",
        evidence_source="cloudtrail-s3",
        validated=True,
        event_id=event_id,
        event_name="AuthorizeSecurityGroupIngress",
        time=T0,
    )


def unknown() -> Provenance:
    return Provenance(confidence="unknown", reason="created before the trail started")


def path(path_id: str, provenance: dict, completing: Provenance | None) -> AttackPath:
    edges = [
        Edge(src=r.src, dst=r.dst, type=r.type, key=r.key, provenance=provenance.get(r))
        for r in (SSH, ATTACH, USES)
    ]
    return AttackPath(
        path_id=path_id,
        entry="internet",
        target="role:web-role",
        edges=edges,
        score=40.0,
        factors=Factors(E=1, I=1, A=0.4),
        completing_event=completing,
    )


def truth(completing: str | None = "evt-1", *, scenario: str = "s1", path_id: str = "p-1") -> dict:
    return {
        "scenarios": [
            {
                "id": scenario,
                "path_id": path_id,
                "completing_event_id": completing,
                "edges": [
                    {**SSH.model_dump(), "created_after_trail": True, "event_id": "evt-1"},
                    {**ATTACH.model_dump(), "created_after_trail": False, "event_id": None},
                    {**USES.model_dump(), "created_after_trail": False, "event_id": None},
                ],
            }
        ]
    }


def test_a_correct_resolver_scores_full_coverage_and_the_right_completing_event():
    good = path("p-1", {SSH: confirmed("evt-1"), ATTACH: unknown(), USES: unknown()}, confirmed("evt-1"))
    result = e3.run_e3(e3.parse_truth(truth()), [good])
    assert result.coverage == 1.0 and result.correct_event_rate == 1.0
    assert result.false_confirmed == 0 and result.completing_accuracy == 1.0
    assert len(result.eligible) == 1 and len(result.edges) == 3


def test_edges_from_before_the_trail_are_not_in_the_denominator():
    good = path("p-1", {SSH: confirmed("evt-1")}, confirmed("evt-1"))  # the other two have no provenance
    result = e3.run_e3(e3.parse_truth(truth()), [good])
    assert result.coverage == 1.0
    assert {e.confidence for e in result.edges if not e.after_trail} == {"missing"}


def test_a_confirmed_edge_with_the_wrong_event_counts_as_covered_but_not_correct():
    wrong = path("p-1", {SSH: confirmed("evt-9")}, confirmed("evt-9"))
    result = e3.run_e3(e3.parse_truth(truth()), [wrong])
    assert result.coverage == 1.0 and result.correct_event_rate == 0.0 and result.completing_accuracy == 0.0


def test_claiming_confirmed_for_a_change_before_the_trail_is_counted():
    liar = path("p-1", {SSH: confirmed("evt-1"), ATTACH: confirmed("evt-2")}, confirmed("evt-1"))
    result = e3.run_e3(e3.parse_truth(truth()), [liar])
    assert result.false_confirmed == 1


def test_a_missing_path_and_a_missed_edge_lower_the_scores():
    result = e3.run_e3(e3.parse_truth(truth()), [])
    assert result.coverage == 0.0 and result.completing_accuracy == 0.0
    assert result.scenarios[0].path_found is False
    unconfirmed = path("p-1", {SSH: unknown()}, None)
    assert e3.run_e3(e3.parse_truth(truth()), [unconfirmed]).coverage == 0.0


def test_a_scenario_whose_last_change_predates_the_trail_expects_no_event():
    plain = path("p-1", {SSH: unknown()}, None)
    result = e3.run_e3(e3.parse_truth(truth(completing=None)), [plain])
    assert result.completing_accuracy == 1.0
    claims = path("p-1", {SSH: unknown()}, confirmed("evt-3"))
    assert e3.run_e3(e3.parse_truth(truth(completing=None)), [claims]).completing_accuracy == 0.0


def test_the_csv_rows_say_what_happened():
    good = path("p-1", {SSH: confirmed("evt-1"), ATTACH: unknown(), USES: unknown()}, confirmed("evt-1"))
    result = e3.run_e3(e3.parse_truth(truth()), [good])
    assert e3.scenario_rows(result)[0]["completing_correct"] is True
    assert e3.edge_rows(result)[0]["correct_event"] is True and e3.edge_rows(result)[1]["correct_event"] == ""


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ([], "mapping"),
        ({"scenarios": [{"id": "a"}]}, "path_id"),
        ({"scenarios": [{"id": "a", "path_id": "p", "edges": []}]}, "no edges"),
        (
            {
                "scenarios": [
                    {"id": "a", "path_id": "p", "edges": [{"src": "x", "dst": "y", "type": "reaches"}]}
                ]
            },
            "created_after_trail",
        ),
        (
            {
                "scenarios": [
                    {
                        "id": "a",
                        "path_id": "p",
                        "edges": [{"src": "x", "dst": "y", "type": "nope", "created_after_trail": True}],
                    }
                ]
            },
            "known type",
        ),
    ],
)
def test_a_bad_truth_file_is_refused(raw, message):
    with pytest.raises(e3.TruthError, match=message):
        e3.parse_truth(raw)


def test_duplicate_scenario_ids_are_refused():
    both = truth()
    both["scenarios"] = both["scenarios"] * 2
    with pytest.raises(e3.TruthError, match="same id"):
        e3.parse_truth(both)


def test_the_files_load(tmp_path):
    (tmp_path / "t.json").write_text(json.dumps(truth()), encoding="utf-8")
    (tmp_path / "a.json").write_text(
        json.dumps([path("p-1", {SSH: confirmed("evt-1")}, confirmed("evt-1")).model_dump(mode="json")]),
        encoding="utf-8",
    )
    result = e3.run_e3(e3.load_truth(tmp_path / "t.json"), e3.load_annotated(tmp_path / "a.json"))
    assert result.completing_accuracy == 1.0
    (tmp_path / "bad.json").write_text("{}", encoding="utf-8")
    with pytest.raises(e3.TruthError, match="list"):
        e3.load_annotated(tmp_path / "bad.json")
