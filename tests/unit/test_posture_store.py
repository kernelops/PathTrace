"""The findings store: scans, findings, skipped checks, status changes and the diff between scans."""

from datetime import UTC, datetime, timedelta

import pytest

from pathtrace.posture.engine import ScanResult, Skipped, run_checks
from pathtrace.posture.store import FindingsStore
from pathtrace.schemas import Finding, Severity
from tests.unit.posture_cases import CASES, NOW, snapshot

T0 = datetime(2026, 12, 2, 16, 0, tzinfo=UTC)


def finding(check_id="C08", arn="arn:sg-1", severity=Severity.HIGH, **evidence) -> Finding:
    return Finding(
        check_id=check_id,
        severity=severity,
        resource_arn=arn,
        title="t",
        evidence=evidence or {"port": 22},
        cis_ref="5.2",
        fix_hint="fix it",
        created_at=NOW,
        updated_at=NOW,
    )


def result(*findings: Finding, skipped=()) -> ScanResult:
    return ScanResult(findings=list(findings), skipped=list(skipped), checks_run=["C08"])


@pytest.fixture
def store():
    with FindingsStore() as s:
        yield s


def test_a_scan_round_trips(store):
    f = finding(evidence_key="x")
    scan_id = store.add_scan(
        "vuln", T0, result(f, skipped=[Skipped("C10", "service 'ebs' is not in the snapshot")]), "snap.json"
    )
    assert store.findings(scan_id) == [f]
    assert store.skipped(scan_id) == [Skipped("C10", "service 'ebs' is not in the snapshot")]
    [row] = store.scans()
    assert (row.id, row.env, row.started, row.snapshot_path) == (scan_id, "vuln", T0, "snap.json")


def test_findings_come_back_in_a_stable_order(store):
    scan_id = store.add_scan(
        "vuln", T0, result(finding("C09", "b"), finding("C08", "z"), finding("C08", "a"))
    )
    assert [(f.check_id, f.resource_arn) for f in store.findings(scan_id)] == [
        ("C08", "a"),
        ("C08", "z"),
        ("C09", "b"),
    ]


def test_scans_are_listed_newest_first_and_filtered_by_env(store):
    a = store.add_scan("vuln", T0, result())
    b = store.add_scan("clean", T0, result())
    c = store.add_scan("vuln", T0 + timedelta(hours=1), result())
    assert [s.id for s in store.scans()] == [c, b, a]
    assert [s.id for s in store.scans("vuln")] == [c, a]


def test_status_can_be_changed_for_one_finding(store):
    scan_id = store.add_scan("vuln", T0, result(finding(), finding(arn="arn:sg-2")))
    store.set_status(scan_id, "C08", "arn:sg-1", "accepted")
    status = {f.resource_arn: f.status for f in store.findings(scan_id)}
    assert status == {"arn:sg-1": "accepted", "arn:sg-2": "open"}


def test_status_of_a_missing_finding_is_an_error(store):
    scan_id = store.add_scan("vuln", T0, result(finding()))
    with pytest.raises(KeyError):
        store.set_status(scan_id, "C08", "arn:nope", "fixed")


def test_bad_status_is_rejected(store):
    scan_id = store.add_scan("vuln", T0, result(finding()))
    with pytest.raises(Exception, match="CHECK"):
        store._db.execute("UPDATE findings SET status = 'ignored' WHERE scan_id = ?", (scan_id,))


# ---------- diff ----------


def test_diff_shows_new_fixed_and_unchanged(store):
    old = store.add_scan("vuln", T0, result(finding(arn="arn:keep"), finding(arn="arn:gone")))
    new = store.add_scan(
        "vuln", T0 + timedelta(days=1), result(finding(arn="arn:keep"), finding(arn="arn:fresh"))
    )
    d = store.diff(old, new)
    assert [f.resource_arn for f in d.new] == ["arn:fresh"]
    assert [f.resource_arn for f in d.fixed] == ["arn:gone"]
    assert [f.resource_arn for f in d.unchanged] == ["arn:keep"]
    assert d.not_assessed == []


def test_a_check_that_could_not_run_is_not_called_fixed(store):
    """Nobody looked, so the finding is not fixed."""
    old = store.add_scan("vuln", T0, result(finding("C08", "arn:sg-1"), finding("C09", "arn:sg-2")))
    new = store.add_scan(
        "vuln",
        T0 + timedelta(days=1),
        result(skipped=[Skipped("C08", "service 'ec2_vpc' was not collected")]),
    )
    d = store.diff(old, new)
    assert [f.check_id for f in d.not_assessed] == ["C08"]
    assert [f.check_id for f in d.fixed] == ["C09"]


def test_the_same_check_on_a_different_resource_is_a_new_finding(store):
    old = store.add_scan("vuln", T0, result(finding(arn="arn:sg-1")))
    new = store.add_scan("vuln", T0 + timedelta(days=1), result(finding(arn="arn:sg-2")))
    d = store.diff(old, new)
    assert [f.resource_arn for f in d.new] == ["arn:sg-2"]
    assert [f.resource_arn for f in d.fixed] == ["arn:sg-1"]


def test_diff_of_a_scan_with_itself_is_all_unchanged(store):
    scan_id = store.add_scan("vuln", T0, result(finding(), finding(arn="arn:b")))
    d = store.diff(scan_id, scan_id)
    assert len(d.unchanged) == 2
    assert d.new == d.fixed == d.not_assessed == []


# ---------- real scans ----------


def test_a_real_scan_before_and_after_a_fix(store):
    fail, ok = CASES["C08"]
    before = store.add_scan("vuln", T0, run_checks(snapshot(**fail), only=["C08"]))
    after = store.add_scan("vuln", T0 + timedelta(days=1), run_checks(snapshot(**ok), only=["C08"]))
    d = store.diff(before, after)
    assert len(d.fixed) == 1
    assert d.new == d.unchanged == d.not_assessed == []


def test_the_store_persists_to_a_file(tmp_path):
    path = tmp_path / "findings.sqlite"
    with FindingsStore(path) as first:
        scan_id = first.add_scan("vuln", T0, result(finding()))
    with FindingsStore(path) as second:
        assert [f.check_id for f in second.findings(scan_id)] == ["C08"]
