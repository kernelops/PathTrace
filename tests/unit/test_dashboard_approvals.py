"""The Approve and Undo gate. The demo executor changes nothing, and the real one is N7's."""

import copy
import json
from pathlib import Path

import pytest

from pathtrace.dashboard.approvals import (
    ENV_VAR,
    ApprovalError,
    Approvals,
    DemoExecutor,
    ExecutorBundle,
    demo_bundle,
    load_executor,
)
from pathtrace.dashboard.inputs import ResponsesFile
from pathtrace.dashboard.workspace import Workspace
from pathtrace.interfaces import Executor

DEMO = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "demo"
RUNS = {
    r.run_id: r
    for r in ResponsesFile.model_validate(
        json.loads((DEMO / "responses.json").read_text(encoding="utf-8"))
    ).runs
}
WAITING, UNDOABLE, DONE = RUNS["run-2"], RUNS["run-4"], RUNS["run-0"]
WS = Workspace(DEMO)


def verify(patch):
    verifier = WS.verifier("vuln")
    return verifier.run(patch) if patch.target_path in {p.path_id for p in verifier.before_paths} else None


def gate(**kw) -> Approvals:
    return Approvals(demo_bundle(), verify, **kw)


# ---------- choosing an executor ----------


def test_no_executor_means_nothing_to_click():
    approvals = Approvals(None)
    assert not approvals.enabled and ENV_VAR in approvals.why_disabled
    with pytest.raises(ApprovalError, match="No executor"):
        approvals.approve(WAITING, "123456")
    with pytest.raises(ApprovalError, match="No executor"):
        approvals.undo(UNDOABLE, "123456")


def test_the_environment_variable_names_the_executor():
    assert load_executor(None) is None and load_executor("") is None
    bundle = load_executor("demo")
    assert (
        bundle is not None
        and isinstance(bundle.executor, DemoExecutor)
        and isinstance(bundle.executor, Executor)
    )
    for bad in ("nonsense", "pkg:", ":name"):
        with pytest.raises(ValueError):
            load_executor(bad)
    with pytest.raises(ImportError):
        load_executor("no_such_module_anywhere:factory")
    with pytest.raises(TypeError, match="ExecutorBundle"):
        load_executor("pathtrace.dashboard.approvals:DemoExecutor")


def test_a_module_can_supply_its_own_bundle(monkeypatch):
    import sys
    import types

    module = types.ModuleType("fake_n7")
    module.build = lambda: ExecutorBundle(DemoExecutor(), lambda code: None, "n7")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fake_n7", module)
    bundle = load_executor("fake_n7:build")
    assert bundle is not None and bundle.label == "n7"


# ---------- approving ----------


def test_approving_a_verified_patch_with_a_code_applies_it_and_keeps_the_undo_record():
    approvals = gate()
    record = approvals.approve(WAITING, "123456")
    assert record.patch_id == "pt-86003668-01" and record.steps[0]["op"] == "sg.revoke_ingress"
    assert approvals.status["run-2"] == "approved" and approvals.undo_records["run-2"] == record
    assert approvals.bundle.executor.applied == ["pt-86003668-01"]  # type: ignore[union-attr]
    assert "approved run-2" in approvals.log[0]


def test_the_mfa_code_must_be_accepted_first():
    approvals = gate()
    for code in ("", "12345", "1234567", "abcdef", "12 456"):
        with pytest.raises(ApprovalError, match="six digits"):
            approvals.approve(WAITING, code)
    assert approvals.bundle.executor.applied == [] and not approvals.status  # type: ignore[union-attr]


def test_a_patch_the_verifier_rejects_is_never_applied():
    bad = copy.deepcopy(WAITING.model_dump())
    bad["patch"]["ops"] = [
        {"op": "sg.revoke_ingress", "sg": "sg-web", "protocol": "tcp", "port": 80, "cidr": "0.0.0.0/0"}
    ]
    run = WAITING.model_copy(update={"patch": bad["patch"]})
    approvals = gate()
    with pytest.raises(ApprovalError, match="verifier rejects"):
        approvals.approve(run, "123456")
    assert approvals.bundle.executor.applied == []  # type: ignore[union-attr]


def test_a_patch_for_a_path_that_is_not_in_the_scan_cannot_be_checked_so_it_is_refused():
    other = copy.deepcopy(WAITING.patch)
    other["target_path"] = "path-00000000"  # type: ignore[index]
    with pytest.raises(ApprovalError, match="cannot check"):
        gate().approve(WAITING.model_copy(update={"patch": other}), "123456")


def test_a_patch_outside_the_language_is_refused_before_anything_else():
    broken = {**WAITING.patch, "ops": [{"op": "ec2.terminate_instance", "instance": "i-web"}]}  # type: ignore[dict-item]
    with pytest.raises(ApprovalError, match="not valid"):
        gate().approve(WAITING.model_copy(update={"patch": broken}), "123456")


def test_only_a_run_that_is_waiting_and_carries_a_patch_can_be_approved():
    approvals = gate()
    for run in (DONE, UNDOABLE, RUNS["run-3"]):
        with pytest.raises(ApprovalError, match="not waiting"):
            approvals.approve(run, "123456")
    with pytest.raises(ApprovalError, match="no patch"):
        approvals.approve(WAITING.model_copy(update={"patch": None}), "123456")


def test_a_run_cannot_be_approved_twice():
    approvals = gate()
    approvals.approve(WAITING, "123456")
    with pytest.raises(ApprovalError, match="not waiting"):
        approvals.approve(WAITING, "123456")
    assert approvals.bundle.executor.applied == ["pt-86003668-01"]  # type: ignore[union-attr]


def test_without_a_verifier_hook_the_gate_still_checks_the_patch_is_valid():
    approvals = Approvals(demo_bundle())
    assert approvals.approve(WAITING, "123456").patch_id == "pt-86003668-01"


# ---------- denying and undoing ----------


def test_denying_records_the_decision_and_closes_the_request():
    approvals = gate()
    approvals.deny(WAITING)
    assert approvals.status["run-2"] == "denied" and "denied run-2" in approvals.log[0]
    with pytest.raises(ApprovalError, match="not waiting"):
        approvals.approve(WAITING, "123456")
    with pytest.raises(ApprovalError, match="not waiting"):
        approvals.deny(WAITING)


def test_an_applied_run_with_an_undo_record_can_be_undone_once():
    approvals = gate()
    approvals.undo(UNDOABLE, "123456")
    assert approvals.status["run-4"] == "undone" and approvals.bundle.executor.undone == ["pt-auto-4"]  # type: ignore[union-attr]
    with pytest.raises(ApprovalError, match="nothing to undo"):
        approvals.undo(UNDOABLE, "123456")


def test_undo_needs_the_mfa_code_and_a_record():
    approvals = gate()
    with pytest.raises(ApprovalError, match="six digits"):
        approvals.undo(UNDOABLE, "12")
    with pytest.raises(ApprovalError, match="nothing to undo"):
        approvals.undo(DONE, "123456")
    assert approvals.bundle.executor.undone == []  # type: ignore[union-attr]


def test_a_run_approved_in_this_session_can_be_undone():
    approvals = gate()
    approvals.approve(WAITING, "123456")
    approvals.undo(WAITING, "654321")
    assert approvals.bundle.executor.undone == ["pt-86003668-01"]  # type: ignore[union-attr]
