"""Snapshot: one read-only collection of an AWS account. Produced by collect (N4)."""

from typing import Any

from pydantic import AwareDatetime, Field

from pathtrace.schemas.common import Contract


class Snapshot(Contract):
    """The raw account state, one entry per collector plugin.

    `services` maps a plugin name (`iam`, `s3`, `ec2_vpc`, ...) to that plugin's raw JSON. A plugin
    that could not read something records a marker instead of silently returning nothing, so a
    missing permission shows up as a visible gap.
    """

    UNTRUSTED_FIELDS = ("services",)  # tags, names and descriptions are attacker-controllable

    collected_at: AwareDatetime
    region: str
    # SHA-256 of the account ID plus a local salt, as 64 hex characters. A raw 12-digit
    # account ID never fits this pattern, so one cannot end up here by accident.
    account_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    services: dict[str, dict[str, Any]]
