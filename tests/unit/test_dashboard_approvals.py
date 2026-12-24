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
    """A gate whose executor wants an MFA code (the six-digit tests below use it)."""
    return Approvals(demo_bundle(mfa_required=True), verify, **kw)


def id_gate(**kw) -> Approvals:
    """A gate whose executor wants the patch id typed, as on this project's account."""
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
    assert bundle.mfa_required is False
    with_mfa = load_executor("demo-mfa")
    assert with_mfa is not None and with_mfa.mfa_required is True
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
    assert bundle.mfa_required is True  # a real executor asks for a code unless it says otherwise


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
    approvals = Approvals(demo_bundle(mfa_required=True))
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


# ---------- confirming by typing the patch id (no MFA device on this account) ----------

PATCH_ID = "pt-86003668-01"


def test_without_mfa_the_person_confirms_by_typing_the_patch_id():
    approvals = id_gate()
    assert not approvals.mfa_required
    record = approvals.approve(WAITING, PATCH_ID)
    assert record.patch_id == PATCH_ID and approvals.status["run-2"] == "approved"
    assert approvals.bundle.executor.applied == [PATCH_ID]  # type: ignore[union-attr]


def test_the_patch_id_may_have_spaces_around_it_but_nothing_else_is_accepted():
    approvals = id_gate()
    for wrong in ("", "123456", "pt-86003668-02", "PT-86003668-01", "yes", "pt-86003668-01 extra"):
        with pytest.raises(ApprovalError, match="type the patch id pt-86003668-01"):
            approvals.approve(WAITING, wrong)
    assert approvals.bundle.executor.applied == [] and not approvals.status  # type: ignore[union-attr]
    assert approvals.approve(WAITING, f"  {PATCH_ID}\n").patch_id == PATCH_ID


def test_a_six_digit_code_is_not_what_an_executor_without_mfa_wants():
    with pytest.raises(ApprovalError, match="type the patch id"):
        id_gate().approve(WAITING, "123456")


def test_the_verifier_still_runs_before_the_confirmation_is_looked_at():
    other = copy.deepcopy(WAITING.patch)
    other["target_path"] = "path-00000000"  # type: ignore[index]
    with pytest.raises(ApprovalError, match="cannot check"):
        id_gate().approve(WAITING.model_copy(update={"patch": other}), PATCH_ID)


def test_undo_without_mfa_needs_the_id_of_the_patch_being_undone():
    approvals = id_gate()
    with pytest.raises(ApprovalError, match="type the patch id pt-auto-4"):
        approvals.undo(UNDOABLE, PATCH_ID)  # the id of another patch is not the one being undone
    assert approvals.bundle.executor.undone == []  # type: ignore[union-attr]
    approvals.undo(UNDOABLE, "pt-auto-4")
    assert approvals.bundle.executor.undone == ["pt-auto-4"]  # type: ignore[union-attr]


def test_a_run_approved_in_the_session_is_undone_with_its_own_patch_id():
    approvals = id_gate()
    approvals.approve(WAITING, PATCH_ID)
    approvals.undo(WAITING, PATCH_ID)
    assert approvals.bundle.executor.undone == [PATCH_ID]  # type: ignore[union-attr]


def test_the_prompt_says_what_the_person_must_do():
    assert id_gate().confirmation_prompt(PATCH_ID) == f"Type {PATCH_ID} to confirm"
    assert gate().confirmation_prompt(PATCH_ID) == f"MFA code to apply {PATCH_ID}"
    assert gate().confirmation_prompt("pt-auto-4", "undo") == "MFA code to undo pt-auto-4"
    assert not Approvals(None).mfa_required and Approvals(None).bundle is None


def test_an_executor_built_from_another_copy_of_the_class_still_loads(monkeypatch):
    """A bundle built from a second copy of ExecutorBundle (a module imported twice) is still a bundle."""
    import sys
    import types

    class OtherCopy:  # the same shape, but not the current ExecutorBundle class
        executor, authenticate, label, mfa_required = object(), staticmethod(lambda code: None), "other", True

    module = types.ModuleType("second_copy_bundle")
    module.make = OtherCopy
    monkeypatch.setitem(sys.modules, "second_copy_bundle", module)
    assert load_executor("second_copy_bundle:make").label == "other"
    module.make = lambda: object()
    with pytest.raises(TypeError, match="ExecutorBundle"):
        load_executor("second_copy_bundle:make")
