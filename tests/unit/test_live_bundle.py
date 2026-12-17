"""The dashboard's live executor, with a fake sign-in and the recording fake AWS session."""

from datetime import UTC, datetime

import pytest

from pathtrace.dashboard.approvals import ApprovalError, ExecutorBundle, load_executor
from pathtrace.patch import live_bundle as live
from pathtrace.schemas import UndoRecord
from tests.unit.test_executor import FakeSession, _patch

SSH = {"op": "sg.revoke_ingress", "sg": "sg-0abc", "port": 22, "cidr": "0.0.0.0/0"}


def signed_in(session):
    calls = []

    def assume(code):
        calls.append(code)
        return session

    return live.LiveExecutor(assume=assume), calls


def test_the_dashboard_can_load_it_by_name():
    bundle = load_executor("pathtrace.patch.live_bundle:live_bundle")
    assert isinstance(bundle, ExecutorBundle) and bundle.mfa_required
    assert "pt-apply" in bundle.label


def test_nothing_runs_before_a_code_is_given():
    ex, _ = signed_in(FakeSession())
    with pytest.raises(ApprovalError, match="sign in"):
        ex.apply(_patch(SSH))


@pytest.mark.parametrize("code", ["", "12345", "abcdef", "1234567"])
def test_only_a_six_digit_code_is_sent_to_aws(code):
    ex, calls = signed_in(FakeSession())
    with pytest.raises(ApprovalError, match="six-digit"):
        ex.authenticate(code)
    assert calls == []


def test_a_refused_code_is_a_message_not_a_crash():
    def refuse(code):
        raise RuntimeError("AccessDenied: MultiFactorAuthentication failed")

    ex = live.LiveExecutor(assume=refuse)
    with pytest.raises(ApprovalError, match="refused"):
        ex.authenticate("123456")
    with pytest.raises(ApprovalError, match="sign in"):
        ex.apply(_patch(SSH))


def test_apply_and_undo_go_through_the_executor_after_sign_in():
    session = FakeSession()
    ex, calls = signed_in(session)
    ex.authenticate(" 123456 ")
    record = ex.apply(_patch(SSH))
    ec2 = session.clients["ec2"]
    assert calls == ["123456"]
    assert any(m == "revoke_security_group_ingress" for m, _ in ec2.calls)
    ex.undo(record)
    assert any(m == "authorize_security_group_ingress" for m, _ in ec2.calls)


def test_a_response_plane_record_is_undone_by_the_response_plane_code(monkeypatch):
    seen = {}

    def fake_undo_run(record, aws):
        seen["record"], seen["aws"] = record, aws
        return ["sg.revoke_ingress"]

    monkeypatch.setattr("pathtrace.respond.remediations.undo_run", fake_undo_run)
    ex, _ = signed_in(FakeSession())
    ex.authenticate("123456")
    record = UndoRecord(
        patch_id="run-1",
        applied_at=datetime.now(UTC),
        steps=[
            {"op": "sg.revoke_ingress", "action": "revoke_sg_rule", "target": {"id": "sg-1"}, "before": {}}
        ],
    )
    ex.undo(record)
    assert seen["record"]["patch_id"] == "run-1"
    assert seen["aws"].settings.region == "ap-southeast-2"
