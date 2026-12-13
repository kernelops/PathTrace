"""Alert: a detection-rule hit. Produced by detect (S5), joined to attack paths by correlate (S6)."""

from typing import Literal

from pydantic import AwareDatetime, Field

from pathtrace.schemas.common import Actor, Contract, Severity
from pathtrace.schemas.graph import EdgeRef
from pathtrace.schemas.untrusted import Untrusted

# How an alert relates to a path (build.md, Phase 7, step 4).
Relation = Literal["creates-edge", "uses-edge", "adjacent", "unrelated"]


class PathLink(Contract):
    path_id: str
    relation: Relation
    edge: EdgeRef | None = None  # the edge created or used, when the relation names one


class OtxContext(Contract):
    """AlienVault OTX result for one public IP. Pulse text is third-party text."""

    ip: str | None = None
    pulses: int = Field(ge=0)
    names: list[Untrusted] = Field(default_factory=list)
    tags: list[Untrusted] = Field(default_factory=list)


class Alert(Contract):
    UNTRUSTED_FIELDS = ("resources",)

    rule_id: str  # e.g. "PT-D03"
    attack_technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")  # MITRE ATT&CK, e.g. "T1562.007"
    severity: Severity
    time: AwareDatetime  # time of the first matching event
    event_ids: list[str] = Field(min_length=1)
    actor: Actor
    resources: list[str] = Field(default_factory=list)
    otx: OtxContext | None = None
    path_links: list[PathLink] = Field(default_factory=list)
