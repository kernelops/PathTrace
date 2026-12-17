"""The Approve and Undo buttons (phase S9, task S9.1; build.md Phase 8 step 7).

The dashboard reads with `pt-reader`. Only Approve changes anything, and it does so through an `Executor`
(`pathtrace.interfaces.Executor`, written by N7), after a person has confirmed it. This module
is the gate in front of it:

* **No executor, no buttons.** Without a configured executor the page shows why and offers nothing to click.
* **Only a patch that verifies.** Approve re-runs the verifier on the patch against the current scan and
  refuses unless V0 to V4 pass. A person approving a diff should not be approving something the checks reject.
* **A deliberate confirmation.** What a person must do depends on the executor
  (`ExecutorBundle.mfa_required`):
  * with `mfa_required` the person types a one-time MFA code, and `ExecutorBundle.authenticate(code)` turns it
    into the 15-minute `pt-apply` session. It raises `ApprovalError` for a code it refuses;
  * without it, the person types the **id of the patch** they are approving (or undoing). This is the setting
    for this project's AWS account: it is a project account with a Builder ID sign-in and no IAM user, so
    there is no MFA device that `sts:AssumeRole` could check (docs/aws-account-notes.md). The id is shown
    next to the patch, so typing it is a check that the person looked at what they are about to apply.
  The demo executor changes nothing. `demo` asks for the patch id, `demo-mfa` for a six-digit code.
* **Each action is recorded** in `Approvals.log` (who clicked, what happened), in memory for the session.
  N6's audit table is the durable record.

Choose an executor with the environment variable `PATHTRACE_EXECUTOR`: `demo` or `demo-mfa` for the stand-in
that records and changes nothing, or `package.module:factory` for a callable that returns an `ExecutorBundle`
(N7 provides one).
"""

import importlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from pathtrace.dashboard.inputs import ResponseRun
from pathtrace.interfaces import Executor
from pathtrace.patch.dsl import TypedPatch, parse_patch
from pathtrace.schemas import UndoRecord
from pathtrace.verify.result import Verdict

ENV_VAR = "PATHTRACE_EXECUTOR"


class ApprovalError(Exception):
    """An approval or undo that was refused, with the reason to show."""


@dataclass
class ExecutorBundle:
    executor: Executor
    authenticate: Callable[[str], None]  # raises ApprovalError for a code that is not accepted
    label: str = "executor"
    mfa_required: bool = True  # False: the person confirms by typing the patch id instead of a code


class DemoExecutor:
    """Records what it is asked to do and changes nothing. It never touches AWS."""

    def __init__(self) -> None:
        self.applied: list[str] = []
        self.undone: list[str] = []

    def apply(self, patch: Any) -> UndoRecord:
        self.applied.append(patch.patch_id)
        return UndoRecord(
            patch_id=patch.patch_id,
            applied_at=datetime.now(UTC),
            steps=[{"op": op.op, "before": {}} for op in patch.ops],
        )

    def undo(self, record: UndoRecord) -> None:
        self.undone.append(record.patch_id)


def _six_digits(code: str) -> None:
    if not re.fullmatch(r"\d{6}", code.strip()):
        raise ApprovalError("the MFA code is six digits")


def demo_bundle(mfa_required: bool = False) -> ExecutorBundle:
    """The stand-in executor. It asks for the patch id, or for a six-digit code when `mfa_required`."""
    if mfa_required:
        return ExecutorBundle(DemoExecutor(), _six_digits, "demo with MFA (changes nothing)", True)
    return ExecutorBundle(DemoExecutor(), lambda code: None, "demo (changes nothing)", False)


def load_executor(spec: str | None) -> ExecutorBundle | None:
    """The executor named by `PATHTRACE_EXECUTOR`, or None when nothing is configured."""
    if not spec:
        return None
    if spec in ("demo", "demo-mfa"):
        return demo_bundle(mfa_required=spec == "demo-mfa")
    module, _, name = spec.partition(":")
    if not module or not name:
        raise ValueError(f"{ENV_VAR} must be 'demo', 'demo-mfa' or 'package.module:factory', not {spec!r}")
    bundle = getattr(importlib.import_module(module), name)()
    # Not isinstance: Streamlit reloads changed modules, and a bundle built from the previous copy of this
    # class is still a bundle. Check for what the gate uses.
    if not all(hasattr(bundle, name) for name in ("executor", "authenticate", "label", "mfa_required")):
        raise TypeError(f"{spec} must return an ExecutorBundle")
    return bundle


@dataclass
class Approvals:
    bundle: ExecutorBundle | None
    verify: Callable[[TypedPatch], Verdict | None] | None = None
    status: dict[str, str] = field(default_factory=dict)  # run id -> status set by a click
    undo_records: dict[str, UndoRecord] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return self.bundle is not None

    @property
    def mfa_required(self) -> bool:
        return self.bundle is not None and self.bundle.mfa_required

    def confirmation_prompt(self, patch_id: str, verb: str = "apply") -> str:
        """The label for the confirmation box on the page."""
        if self.mfa_required:
            return f"MFA code to {verb} {patch_id}"
        return f"Type {patch_id} to confirm"

    def _confirm(self, bundle: ExecutorBundle, confirmation: str, patch_id: str) -> None:
        if bundle.mfa_required:
            bundle.authenticate(confirmation)
        elif confirmation.strip() != patch_id:
            raise ApprovalError(f"type the patch id {patch_id} to confirm")

    @property
    def why_disabled(self) -> str:
        return "" if self.enabled else f"No executor is connected. Set {ENV_VAR} (N7 provides the real one)."

    def _record(self, text: str) -> None:
        self.log.append(f"{datetime.now(UTC).isoformat(timespec='seconds')} {text}")

    def approve(self, run: ResponseRun, confirmation: str) -> UndoRecord:
        """`confirmation` is an MFA code, or the patch id when the executor does not need MFA."""
        if self.bundle is None:
            raise ApprovalError(self.why_disabled)
        if run.status != "awaiting_approval" or self.status.get(run.run_id):
            raise ApprovalError(f"{run.run_id} is not waiting for approval")
        if run.patch is None:
            raise ApprovalError(f"{run.run_id} carries no patch to approve")
        try:
            patch = parse_patch(run.patch)
        except (ValueError, ValidationError) as exc:
            raise ApprovalError(f"the patch is not valid: {str(exc)[:160]}") from exc
        if self.verify is not None:
            verdict = self.verify(patch)
            if verdict is None:
                raise ApprovalError("the verifier cannot check this patch against the current scan")
            if not verdict.passed:
                raise ApprovalError(f"the verifier rejects this patch: {verdict.feedback}")
        self._confirm(self.bundle, confirmation, patch.patch_id)
        record = self.bundle.executor.apply(patch)
        self.status[run.run_id] = "approved"
        self.undo_records[run.run_id] = record
        self._record(f"approved {run.run_id} ({patch.patch_id})")
        return record

    def deny(self, run: ResponseRun) -> None:
        if run.status != "awaiting_approval" or self.status.get(run.run_id):
            raise ApprovalError(f"{run.run_id} is not waiting for approval")
        self.status[run.run_id] = "denied"
        self._record(f"denied {run.run_id}")

    def undo(self, run: ResponseRun, confirmation: str) -> None:
        if self.bundle is None:
            raise ApprovalError(self.why_disabled)
        raw = self.undo_records.get(run.run_id) or (UndoRecord.model_validate(run.undo) if run.undo else None)
        if raw is None or self.status.get(run.run_id) == "undone":
            raise ApprovalError(f"{run.run_id} has nothing to undo")
        self._confirm(self.bundle, confirmation, raw.patch_id)
        self.bundle.executor.undo(raw)
        self.status[run.run_id] = "undone"
        self._record(f"undid {run.run_id}")
