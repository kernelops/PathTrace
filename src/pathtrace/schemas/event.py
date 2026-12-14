"""Event: one normalised CloudTrail or EventBridge record. Produced by normalise (S2)."""

from typing import Any, ClassVar, Self

from pydantic import AwareDatetime, Field, model_validator

from pathtrace.schemas.common import Actor, Contract
from pathtrace.schemas.untrusted import Untrusted

# Fields that always carry text from outside the platform. Every Event lists these in
# `untrusted_fields`, whatever the producer wrote.
ALWAYS_UNTRUSTED: tuple[str, ...] = (
    "src_ip",
    "user_agent",
    "request",
    "response",
    "error",
    "resources",
    "additional",
)


class Api(Contract):
    service: str  # CloudTrail eventSource, e.g. "ec2.amazonaws.com"
    operation: str  # CloudTrail eventName, e.g. "AuthorizeSecurityGroupIngress"


class ErrorInfo(Contract):
    code: str | None = None
    message: Untrusted | None = None


class Event(Contract):
    """Field names follow OCSF API Activity where practical (plan section 7.2)."""

    UNTRUSTED_FIELDS: ClassVar[tuple[str, ...]] = ALWAYS_UNTRUSTED

    event_id: str
    time: AwareDatetime
    actor: Actor
    api: Api
    src_ip: Untrusted | None = None  # may be a service name such as "ec2.amazonaws.com"
    user_agent: Untrusted | None = None
    request: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    # CloudTrail additionalEventData, for example {"MFAUsed": "No"} on a console sign-in.
    additional: dict[str, Any] | None = None
    error: ErrorInfo | None = None
    resources: list[str] = Field(default_factory=list)  # ARNs; object keys can hold hostile text
    untrusted_fields: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _flag_untrusted(self) -> Self:
        for name in ALWAYS_UNTRUSTED:
            if name not in self.untrusted_fields:
                self.untrusted_fields.append(name)
        return self
