"""Building blocks shared by the seven contracts."""

from enum import StrEnum
from typing import ClassVar

from pydantic import BaseModel, ConfigDict


class Contract(BaseModel):
    """Base class for every shared data contract.

    Unknown fields are rejected, so a typo or a drifting producer fails loudly.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # Fields that hold text from AWS or a third party but cannot be typed `Untrusted`: raw JSON
    # fragments and free-form dicts. Plain-string fields use the `Untrusted` type instead.
    # Consumers that build prompts must quote both kinds.
    UNTRUSTED_FIELDS: ClassVar[tuple[str, ...]] = ()


class Severity(StrEnum):
    """Severity band. Risk scores map to bands: 0-25 low, 25-50 medium, 50-75 high, 75-100 critical."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Actor(Contract):
    """Who made an API call (OCSF-style actor)."""

    type: str  # CloudTrail userIdentity.type: IAMUser, AssumedRole, Root, AWSService, ...
    arn: str | None = None
    access_key: str | None = None
    session_issuer: str | None = None  # role ARN that issued the session, if any
