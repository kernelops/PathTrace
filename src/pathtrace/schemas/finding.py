"""Finding: one posture-check result. Produced by posture (S2), also by the managed-service importers."""

from typing import Any, Literal

from pydantic import AwareDatetime, Field

from pathtrace.schemas.common import Contract, Severity


class Finding(Contract):
    UNTRUSTED_FIELDS = ("evidence",)  # raw AWS JSON fragment

    check_id: str  # "C08" for posture checks; importers use their own ids
    severity: Severity
    resource_arn: str
    title: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    cis_ref: str | None = None  # CIS AWS Foundations Benchmark control id
    fix_hint: str = ""
    status: Literal["open", "fixed", "accepted"] = "open"
    created_at: AwareDatetime | None = None
    updated_at: AwareDatetime | None = None
