"""Run every registered plugin against a live account and assemble one Snapshot."""

from __future__ import annotations

import boto3

from pathtrace.collect import plugins  # noqa: F401 - importing registers every plugin
from pathtrace.collect.base import REGISTRY
from pathtrace.collect.store import build_snapshot
from pathtrace.schemas import Snapshot


def collect_account(session: boto3.Session, region: str) -> tuple[Snapshot, dict[str, str]]:
    """Collect all services. Returns the snapshot and a map of service -> error for any that failed,
    so a denied permission is reported rather than silently producing an empty service."""
    account_id = session.client("sts").get_caller_identity()["Account"]
    services: dict[str, dict] = {}
    errors: dict[str, str] = {}
    for name, fn in REGISTRY.items():
        try:
            services[name] = fn(session, region)
        except Exception as exc:  # noqa: BLE001 - one service failing must not lose the rest
            services[name] = {"_error": f"{type(exc).__name__}: {exc}"}
            errors[name] = f"{type(exc).__name__}: {exc}"
    return build_snapshot(account_id, region, services), errors
