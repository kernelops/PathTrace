"""Event builders shared by the response-plane tests."""

import uuid
from datetime import UTC, datetime
from typing import Any

from pathtrace.schemas import Actor, Api, Event

ACCOUNT = "111122223333"
REGION = "ap-southeast-2"
WHEN = datetime(2026, 12, 14, 11, 59, 30, tzinfo=UTC)
DEV = Actor(type="IAMUser", arn=f"arn:aws:iam::{ACCOUNT}:user/pathtrace/dev-priya", access_key="AKIAEXAMPLE")


def event(
    service: str,
    operation: str,
    request: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
    *,
    actor: Actor = DEV,
    region: str | None = REGION,
    when: datetime = WHEN,
    src_ip: str = "203.0.113.10",
    event_id: str | None = None,
) -> Event:
    return Event(
        event_id=event_id or str(uuid.uuid4()),
        time=when,
        region=region,
        actor=actor,
        api=Api(service=service, operation=operation),
        src_ip=src_ip,
        request=request,
        response=response,
    )


def open_ssh(group_id: str, rule_id: str | None = None) -> Event:
    """AuthorizeSecurityGroupIngress that opens port 22 to the world, as CloudTrail records it."""
    response = (
        {"securityGroupRuleSet": {"items": [{"securityGroupRuleId": rule_id}]}}
        if rule_id is not None
        else None
    )
    return event(
        "ec2.amazonaws.com",
        "AuthorizeSecurityGroupIngress",
        {
            "groupId": group_id,
            "ipPermissions": {
                "items": [
                    {
                        "ipProtocol": "tcp",
                        "fromPort": 22,
                        "toPort": 22,
                        "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                    }
                ]
            },
        },
        response,
    )
