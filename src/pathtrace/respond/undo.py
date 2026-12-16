"""Reverse a run from the undo record it stored before it changed anything (phase N6).

Not run in a Lambda: a person runs it, with credentials that may make the change (`pathtrace respond undo`).
Reversing is deliberate, so it is never automatic.

The record was written by `remediations.run_remediation` before the change, one step per change, each with
the target and what was there before. Undoing replays the steps backwards and marks the run `undone`. A run
can be undone once.
"""

from typing import Any

from pathtrace.respond.clients import Aws
from pathtrace.respond.remediations import undo_run
from pathtrace.respond.runs import finish, iso
from pathtrace.respond.store import Store


def undo(aws: Aws, store: Store, run_id: str) -> list[str]:
    """Put back what the run changed. Returns the operations that were reversed."""
    record = store.get_undo(run_id)
    if record is None:
        raise LookupError(f"no undo record for {run_id}: nothing was changed, or it has expired")
    run = next((r for r in store.list_runs() if r.get("run_id") == run_id), None)
    if run is not None and run["status"] == "undone":
        raise ValueError(f"{run_id} was already undone")
    done = undo_run(record, aws)
    if run is not None:
        store.save_run(finish(run, "undone", f"undone at {iso(aws.now())}: {', '.join(done)}"))
    return done


def find(store: Store, run_id: str) -> dict[str, Any] | None:
    return next((r for r in store.list_runs() if r.get("run_id") == run_id), None)
