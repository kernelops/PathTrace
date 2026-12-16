"""The files the dashboard reads besides snapshots (phase S9).

Three of the eight pages show data that other phases produce: the response pipeline's runs (N6), the sweeper
and the bill (N1, N8), and per-edge provenance (N5). Those phases are not built yet, so this module fixes the
shape of each file. The producers write it, the dashboard reads it, and a file that does not fit is reported
on the page rather than crashing it.

`responses.json`, one entry per pipeline run. The five timestamps are plan section 12.2: T0 the event's own
time, T1 received by EventBridge, T2 alert recorded (MTTD = T2 - T0), T3 action done, T4 verified (MTTR = T4
- T0).

    {"runs": [{"run_id": "run-1", "rule_id": "PT-D03", "severity": "high", "resource": "sg-0a1b...",
               "action": "revoke_sg_rule", "mode": "auto", "status": "done", "delivery": "regional",
               "t0": "2026-12-02T14:07:11Z", "t1": "...", "t2": "...", "t3": "...", "t4": "...",
               "patch": {...}, "undo": {...}, "detail": "..."}]}

`hygiene.json`, from the sweeper and Cost Explorer:

    {"checked_at": "...", "resources": [{"type": "nat-gateway", "id": "nat-0a1", "region": "ap-southeast-2",
                                          "monthly_cost_usd": 32.4, "note": "..."}],
     "spend": {"month_to_date_usd": 3.2, "budget_usd": 25.0, "by_service": {"Amazon S3": 0.12}}}

`provenance/<scan>.json`, the creating change of each edge (the `Provenance` contract of the shared schemas):

    {"edges": [{"src": "internet", "dst": "sg:pt-web", "type": "reaches", "key": "tcp/22",
                "provenance": {"confidence": "confirmed", "event_id": "...", ...}}]}

Everything in these files can contain text from the account (resource names, details), so the pages show it as
plain text, and the report escapes it.
"""

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import AwareDatetime, Field

from pathtrace.schemas import EdgeRef, Provenance, Untrusted
from pathtrace.schemas.common import Contract

Mode = Literal["auto", "human", "notify"]
# How the event that started the run reached the response plane. IAM, global STS and sign-in calls are
# recorded in us-east-1, where this account cannot run EventBridge, so they are found by polling and arrive
# later (docs/aws-account-notes.md). MTTD and MTTR are reported separately for the two.
Delivery = Literal["regional", "global"]
Status = Literal["done", "awaiting_approval", "approved", "denied", "failed", "undone"]


class ResponseRun(Contract):
    UNTRUSTED_FIELDS = ("patch", "undo")

    run_id: str
    rule_id: str = Field(pattern=r"^PT-D\d{2}$")
    severity: Literal["low", "medium", "high", "critical"]
    resource: Untrusted
    action: str
    mode: Mode
    status: Status
    delivery: Delivery = "regional"
    t0: AwareDatetime
    t1: AwareDatetime | None = None
    t2: AwareDatetime | None = None
    t3: AwareDatetime | None = None
    t4: AwareDatetime | None = None
    patch: dict[str, Any] | None = None  # the patch waiting for approval, in the 14-operation language
    undo: dict[str, Any] | None = None  # an `UndoRecord`, when the run can be undone
    detail: Untrusted = Untrusted("")

    @property
    def mttd(self) -> float | None:
        return (self.t2 - self.t0).total_seconds() if self.t2 else None

    @property
    def mttr(self) -> float | None:
        return (self.t4 - self.t0).total_seconds() if self.t4 else None

    def steps(self) -> dict[str, float]:
        """Seconds spent in each step that has both ends recorded."""
        pairs = (
            ("received", self.t0, self.t1),
            ("alerted", self.t1, self.t2),
            ("acted", self.t2, self.t3),
            ("verified", self.t3, self.t4),
        )
        return {name: (b - a).total_seconds() for name, a, b in pairs if a and b}


class ResponsesFile(Contract):
    runs: list[ResponseRun] = Field(default_factory=list)


class Resource(Contract):
    type: str
    id: Untrusted
    region: str = ""
    monthly_cost_usd: float = Field(default=0.0, ge=0)
    note: Untrusted = Untrusted("")


class Spend(Contract):
    month_to_date_usd: float = Field(ge=0)
    budget_usd: float = Field(gt=0)
    by_service: dict[str, float] = Field(default_factory=dict)


class HygieneFile(Contract):
    checked_at: AwareDatetime | None = None
    resources: list[Resource] = Field(default_factory=list)
    spend: Spend | None = None


class ProvenanceEntry(Contract):
    UNTRUSTED_FIELDS = ("provenance",)

    src: str
    dst: str
    type: str
    key: str | None = None
    provenance: Provenance

    def ref(self) -> EdgeRef:
        return EdgeRef(src=self.src, dst=self.dst, type=self.type, key=self.key)  # type: ignore[arg-type]


class ProvenanceFile(Contract):
    edges: list[ProvenanceEntry] = Field(default_factory=list)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_responses(path: Path) -> ResponsesFile:
    return ResponsesFile.model_validate(read_json(path))


def load_hygiene(path: Path) -> HygieneFile:
    return HygieneFile.model_validate(read_json(path))


def load_provenance(path: Path) -> ProvenanceFile:
    return ProvenanceFile.model_validate(read_json(path))
