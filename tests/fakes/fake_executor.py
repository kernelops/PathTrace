"""Fake Executor: records patches and hands back undo records. It never touches AWS."""

from collections.abc import Callable
from datetime import UTC, datetime

from pathtrace.schemas import Patch, UndoRecord


def _utcnow() -> datetime:
    return datetime.now(UTC)


class FakeExecutor:
    def __init__(self, now: Callable[[], datetime] = _utcnow) -> None:
        self._now = now
        self.applied: list[Patch] = []
        self.undone: list[str] = []

    def apply(self, patch: Patch) -> UndoRecord:
        self.applied.append(patch)
        return UndoRecord(
            patch_id=patch.patch_id,
            applied_at=self._now(),
            steps=[{"op": op.op, "before": {}} for op in patch.ops],
        )

    def undo(self, record: UndoRecord) -> None:
        if record.patch_id not in {p.patch_id for p in self.applied}:
            raise ValueError(f"patch {record.patch_id} was never applied")
        if record.patch_id in self.undone:
            raise ValueError(f"patch {record.patch_id} was already undone")
        self.undone.append(record.patch_id)
