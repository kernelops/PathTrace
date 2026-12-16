"""Collector plumbing: a registry of per-service plugins, pagination, and safe read helpers.

Each plugin reads one AWS service with read-only calls and returns that service's raw JSON under the
exact keys the posture checks and graph builder expect (see docs/build.md Phase 3 and the
(service, key) pairs the checks require). A plugin never raises for a single missing resource: it
records what it could read and leaves a marker for what it could not, so a missing permission shows
up as a visible gap rather than a silent zero.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

# Adaptive retries ride out throttling; the collector is read-only so retries are always safe.
BOTO_CFG = Config(retries={"mode": "adaptive", "max_attempts": 10})

# name -> function(session, region) -> service dict
REGISTRY: dict[str, Callable[[boto3.Session, str], dict[str, Any]]] = {}


def plugin(name: str) -> Callable[[Callable[..., dict]], Callable[..., dict]]:
    """Register a collector under its Snapshot.services key (iam, s3, ec2_vpc, ...)."""

    def register(fn: Callable[..., dict]) -> Callable[..., dict]:
        REGISTRY[name] = fn
        return fn

    return register


def client(session: boto3.Session, service: str, region: str) -> Any:
    return session.client(service, region_name=region, config=BOTO_CFG)


def paginate(aws_client: Any, operation: str, key: str, **kwargs: Any) -> list[dict[str, Any]]:
    """Collect every page of a list/describe call into one list."""
    out: list[dict[str, Any]] = []
    paginator = aws_client.get_paginator(operation)
    for page in paginator.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# Error codes that mean "this resource simply has none of X", not a real failure.
_ABSENT = {
    "NoSuchBucketPolicy",
    "NoSuchPublicAccessBlockConfiguration",
    "ServerSideEncryptionConfigurationNotFoundError",
    "NoSuchTagSet",
    "NoSuchEntity",
    "ResourceNotFoundException",
    "AccessPointNotFound",
    "PolicyNotFoundException",
    "ResourceNotFoundFault",
}


def optional(call: Callable[[], Any], *, absent: Any = None) -> Any:
    """Run a read that may legitimately not exist (no policy, no tags). Returns `absent` for the
    'none of those' error codes, and re-raises anything else (a real permission or service problem)."""
    try:
        return call()
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") in _ABSENT:
            return absent
        raise
