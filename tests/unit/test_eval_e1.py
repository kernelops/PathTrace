"""The answer key and experiment E1 (metrics M1 and M2)."""

import pytest
import yaml

from pathtrace.evaluation import answer_key, e1, outputs
from pathtrace.evaluation.answer_key import AnswerKeyError
from pathtrace.schemas import Snapshot
from tests.unit import eval_cases
from tests.unit.lab_builder import ALL_DECOYS, ALL_PATHS, lab

KEY = answer_key.load(outputs.KEY)


def snap(planted=frozenset(), decoys=frozenset()) -> Snapshot:
    return Snapshot(
        collected_at="2026-12-02T15:00:00Z",
        region="ap-southeast-2",
        account_hash="0" * 64,
        services=lab(planted, decoys),
    )


@pytest.fixture(scope="module")
def demo():
    return e1.run_e1(outputs.load_labs(), KEY, KEY.assumed_breach)


# ---------- the key ----------


def test_the_committed_key_is_up_to_date():
    """If this fails, run `python -m tests.unit.eval_cases --write`."""
    assert outputs.KEY.read_text(encoding="utf-8") == eval_cases.text()


def test_the_key_names_twelve_paths_six_decoys_and_the_breach_identities():
    assert [p.id for p in KEY.paths] == [f"P{n}" for n in range(1, 13)]
    assert KEY.decoys == sorted(ALL_DECOYS)
    assert "dev-priya" in KEY.assumed_breach and "d2-role" in KEY.assumed_breach
    assert sum(bool(p.cut) for p in KEY.paths) == 10  # P9 and P11 have no independent expectation


def test_parse_accepts_the_build_md_format_with_a_port():
    key = answer_key.parse(
        yaml.safe_load(
            """
paths:
  - id: P1
    entry: internet
    target: s3://pt-customer-data-SUFFIX
    must_include_edges:
      - {type: reaches, src: internet, dst: sg:pt-web, port: 22}
    expected_cut: [{type: reaches, src: internet, dst: sg:pt-web, key: tcp/22}]
    min_severity: high
decoys: [D1]
findings: {vuln: [C02, "C08:sg-web"], clean: []}
"""
        )
    )
    assert key.paths[0].edges[0].key == "tcp/22" and key.paths[0].min_severity == "high"
    assert [f.label() for f in key.vuln_findings] == ["C02", "C08:sg-web"]


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ([], "mapping"),
        ({"paths": [{"id": "P1"}]}, "needs id, entry and target"),
        (
            {
                "paths": [
                    {"id": "P1", "entry": "a", "target": "b", "must_include_edges": [{"type": "reaches"}]}
                ]
            },
            "src, dst",
        ),
        ({"paths": [{"id": "P1", "entry": "a", "target": "b", "min_severity": "severe"}]}, "min_severity"),
        (
            {"paths": [{"id": "P1", "entry": "a", "target": "b"}, {"id": "P1", "entry": "a", "target": "b"}]},
            "same id",
        ),
        ({"findings": {"vuln": ["X9"]}}, "not a check id"),
    ],
)
def test_a_bad_key_is_refused_with_the_reason(raw, message):
    with pytest.raises(AnswerKeyError, match=message):
        answer_key.parse(raw)


def test_the_real_answer_key_in_labs_parses(caplog):
    # labs/answer_key.yaml was a stub (paths: []) until phase N2 task N2.5 filled it in with the
    # real lab's ground truth. It now describes all twelve planted paths and six decoys; this test
    # checks the file parses and has the right shape, not that it is still empty.
    key = answer_key.load(outputs.REPO / "labs" / "answer_key.yaml")
    assert {p.id for p in key.paths} == {f"P{i}" for i in range(1, 13)}
    assert set(key.decoys) == {f"D{i}" for i in range(1, 7)}
    assert key.assumed_breach  # at least the escalation identities are listed
    assert key.vuln_findings  # at least one posture check is expected to fire on vuln


def test_unreadable_yaml_is_an_answer_key_error(tmp_path):
    (tmp_path / "k.yaml").write_text("paths: [unclosed", encoding="utf-8")
    with pytest.raises(AnswerKeyError, match="not valid YAML"):
        answer_key.load(tmp_path / "k.yaml")


# ---------- E1 on the synthetic lab ----------


def test_every_planted_path_and_finding_is_found_with_no_false_positive(demo):
    assert demo.path_recall == 1.0 and demo.finding_recall == 1.0
    assert demo.false_positive_paths == 0 and demo.paths_on_clean == 0 and demo.paths_on_nearmiss == 0
    assert all(o.found for o in demo.paths)


def test_the_cheapest_fix_of_each_checked_path_is_the_expected_one(demo):
    checked = {o.label: o.cut_ok for o in demo.paths if o.cut_ok is not None}
    assert len(checked) == 10 and all(checked.values())
    assert {o.label for o in demo.paths if o.cut_ok is None} == {"P9", "P11"}


def test_the_key_names_the_checks_that_cannot_apply_to_this_account_type(demo):
    assert KEY.not_applicable_checks == ["C01", "C02"]
    assert demo.not_applicable_checks == ["C01", "C02"]
    assert demo.checks_applicable == 23 and demo.checks_run_of_applicable == 18
    assert demo.checks_not_run == [
        "C03",
        "C11",
        "C12",
        "C19",
        "C25",
    ]  # applicable, but the snapshot lacks the data


def test_a_key_without_the_field_counts_every_check_as_applicable():
    key = answer_key.parse({"findings": {"vuln": ["C08"]}})
    assert key.not_applicable_checks == []
    result = e1.run_e1({"vuln": snap(ALL_PATHS)}, key, [])
    assert result.checks_applicable == 25 and result.checks_run_of_applicable == 18
    assert result.checks_not_run == ["C01", "C02", "C03", "C11", "C12", "C19", "C25"]


def test_not_applicable_checks_must_be_check_ids():
    with pytest.raises(AnswerKeyError, match="not a check id"):
        answer_key.parse({"not_applicable_checks": ["root"]})


def test_checks_that_could_not_run_are_named_not_counted_as_misses(demo):
    vuln = demo.labs["vuln"]
    assert len(vuln.checks_run) == 18 and sorted(vuln.skipped) == [
        "C01",
        "C02",
        "C03",
        "C11",
        "C12",
        "C19",
        "C25",
    ]
    assert demo.not_assessable == []


def test_the_clean_labs_findings_are_the_documented_baseline(demo):
    assert demo.unexpected_clean == [] and all(f.found for f in demo.tolerated_clean)


def test_vuln_paths_that_match_no_planted_path_are_reported(demo):
    unmatched = demo.unmatched_vuln_paths
    assert len(unmatched) == 10 and len(demo.labs["vuln"].paths) == 24
    assert all(p.entry.startswith("user:") for p in unmatched)  # more routes from the assumed-breach users


def test_a_missed_path_lowers_recall_and_is_named():
    """Plant only P1 to P11: P12 is in the key but not in the account."""
    result = e1.run_e1({"vuln": snap(ALL_PATHS - {"P12"})}, KEY, KEY.assumed_breach)
    assert result.path_recall == pytest.approx(11 / 12)
    assert [o.label for o in result.paths if not o.found] == ["P12"]
    assert result.finding_recall == pytest.approx(7 / 8)  # C22 on partner-role is gone too


def test_a_path_on_the_clean_lab_is_a_false_positive():
    result = e1.run_e1({"vuln": snap(ALL_PATHS), "clean": snap({"P1"})}, KEY, KEY.assumed_breach)
    assert result.paths_on_clean > 0 and result.false_positive_paths == result.paths_on_clean
    assert any(f.check_id == "C08" for f in result.unexpected_clean)


def test_a_check_that_did_not_run_is_not_a_miss():
    key = answer_key.parse({"findings": {"vuln": ["C25"]}})
    result = e1.run_e1({"vuln": snap(ALL_PATHS)}, key, [])
    assert result.finding_recall is None and [f.spec.label() for f in result.not_assessable] == ["C25"]
    assert e1.finding_rows(result)[0]["status"] == "check did not run"


def test_a_wrong_expected_cut_is_reported():
    spec = {
        "paths": [
            {
                "id": "P5",
                "entry": "internet",
                "target": "s3:pt-public-assets-suffix",
                "must_include_edges": [
                    {"type": "exposes", "src": "internet", "dst": "s3:pt-public-assets-suffix"}
                ],
                "expected_cut": [
                    {"type": "exposes", "src": "internet", "dst": "s3:pt-public-assets-suffix", "key": "nope"}
                ],
                "min_severity": "critical",
            }
        ]
    }
    result = e1.run_e1({"vuln": snap(ALL_PATHS)}, answer_key.parse(spec), KEY.assumed_breach)
    only = result.paths[0]
    assert only.found and only.cut_ok is False and only.severity_ok is False


def test_e1_needs_the_vuln_lab():
    with pytest.raises(ValueError, match="vuln"):
        e1.run_e1({"clean": snap()}, KEY, [])


def test_rows_for_the_csv_files(demo):
    first = e1.path_rows(demo)[0]
    assert first["path"] == "P1" and first["found"] is True and first["matching_paths"] == 2
    assert {r["status"] for r in e1.finding_rows(demo)} == {"found"}


def test_decoys_alone_give_no_path_in_the_nearmiss_lab(demo):
    assert demo.labs["nearmiss"].paths == [] and demo.labs["clean"].paths == []
    assert snap(set(), ALL_DECOYS).services["iam"]  # the decoy lab is a real account, not an empty one
