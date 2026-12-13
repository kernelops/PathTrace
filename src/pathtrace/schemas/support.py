"""Small supporting types used by the interfaces. They are not among the seven contracts."""

from enum import StrEnum
from typing import Any, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from pathtrace.schemas.common import Contract
from pathtrace.schemas.untrusted import Untrusted


class Decision(StrEnum):
    """Result of evaluating one (principal, action, resource) request."""

    ALLOW = "allow"
    EXPLICIT_DENY = "explicit_deny"
    IMPLICIT_DENY = "implicit_deny"
    CONDITIONAL = "conditional"  # a condition key could not be resolved; never treated as ALLOW


class TimeWindow(Contract):
    """A time range. `start` is inclusive, `end` is exclusive."""

    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end <= self.start:
            raise ValueError("end must be after start")
        return self


PolicyKind = Literal["identity", "resource"]


class PolicyIssue(Contract):
    """One IAM Access Analyzer policy-validation finding (verifier check V5)."""

    finding_type: Literal["ERROR", "SECURITY_WARNING", "WARNING", "SUGGESTION"]
    code: str
    message: Untrusted  # may quote text from the policy under test

    @property
    def blocking(self) -> bool:
        """V5 fails on ERROR and SECURITY_WARNING."""
        return self.finding_type in ("ERROR", "SECURITY_WARNING")


class UndoRecord(Contract):
    """What the executor needs to reverse an applied patch."""

    UNTRUSTED_FIELDS = ("steps",)

    patch_id: str
    applied_at: AwareDatetime
    # One entry per applied operation, in order: {"op": "<op name>", "before": {<prior state>}}.
    steps: list[dict[str, Any]] = Field(default_factory=list)
