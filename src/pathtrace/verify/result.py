"""What the verifier reports (phase S7, task S7.3)."""

from typing import Any, Literal

from pydantic import Field

from pathtrace.schemas import Untrusted
from pathtrace.schemas.common import Contract

CheckStatus = Literal["pass", "fail", "skipped"]
CHECKS = {
    "V0": "The patch is valid and applies",
    "V1": "The path is removed",
    "V2": "No new paths",
    "V3": "Normal use is preserved",
    "V4": "Blast radius",
    "V5": "Policy lint",
    "V6": "AWS second opinion",
}
REQUIRED = ("V0", "V1", "V2", "V3", "V4")


class CheckResult(Contract):
    """One check. `reason` quotes names from the account, so it is typed `Untrusted`."""

    UNTRUSTED_FIELDS = ("details",)

    id: str
    name: str
    status: CheckStatus
    reason: Untrusted
    details: dict[str, Any] = Field(default_factory=dict)


class Verdict(Contract):
    """The outcome for one patch. Plain code produced it; no explanation text from a generator was read."""

    UNTRUSTED_FIELDS = ("warnings",)

    patch_id: str
    target_path: str
    checks: list[CheckResult]
    warnings: list[Untrusted] = Field(default_factory=list)
    replay_size: int = 0  # tuples in the replay set
    replay_applicable: int = 0  # of those, how many the evaluator allowed before the patch

    def check(self, check_id: str) -> CheckResult | None:
        return next((c for c in self.checks if c.id == check_id), None)

    @property
    def failed(self) -> list[CheckResult]:
        return [c for c in self.checks if c.status == "fail"]

    @property
    def passed(self) -> bool:
        """Nothing failed, and V0 to V4 all ran and passed. V5 and V6 may be skipped (see `complete`)."""
        required = [self.check(i) for i in REQUIRED]
        return not self.failed and all(c is not None and c.status == "pass" for c in required)

    @property
    def complete(self) -> bool:
        """Every check ran. False when V5 or V6 needed AWS and had none, or V6 needs the live lab."""
        return all(c.status != "skipped" for c in self.checks)

    @property
    def feedback(self) -> Untrusted:
        """Why the patch was rejected, for the generator's next try. Empty when it passed."""
        lines = [f"{c.id} failed: {c.reason}" for c in self.failed]
        skipped = [
            f"{c.id} did not run: {c.reason}"
            for c in self.checks
            if c.status == "skipped" and c.id in REQUIRED
        ]
        return Untrusted("; ".join(lines + skipped))
