"""Run every registered plugin against a live account and assemble one Snapshot."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence

import boto3

from pathtrace.collect import plugins  # noqa: F401 - importing registers every plugin
from pathtrace.collect.base import REGISTRY
from pathtrace.collect.store import build_snapshot
from pathtrace.schemas import Snapshot


def collect_account(
    session: boto3.Session,
    region: str,
    only: Sequence[str] | None = None,
    on_progress: Callable[[str, str], None] | None = None,
) -> tuple[Snapshot, dict[str, str]]:
    """Collect all services (or just `only`). Returns the snapshot and a map of service -> error for
    any that failed, so a denied permission is reported rather than silently producing an empty
    service.

    `on_progress(stage, detail)` is called before and after each service, so the caller can show
    progress: collection makes many sequential API calls and the first IAM call alone (generating
    the credential report) can take 20 seconds.
    """

    def report(stage: str, detail: str = "") -> None:
        if on_progress:
            on_progress(stage, detail)

    report("identity", "asking AWS who we are")
    account_id = session.client("sts").get_caller_identity()["Account"]

    wanted = [n for n in REGISTRY if not only or n in only]
    unknown = sorted(set(only or []) - set(REGISTRY))
    if unknown:
        raise ValueError(f"unknown service(s): {', '.join(unknown)}. Known: {', '.join(sorted(REGISTRY))}")

    services: dict[str, dict] = {}
    errors: dict[str, str] = {}
    for position, name in enumerate(wanted, start=1):
        report("start", f"{name} ({position}/{len(wanted)})")
        started = time.monotonic()
        try:
            services[name] = REGISTRY[name](session, region)
            report("done", f"{name} in {time.monotonic() - started:.1f}s")
        except Exception as exc:  # noqa: BLE001 - one service failing must not lose the rest
            message = f"{type(exc).__name__}: {exc}"
            services[name] = {"_error": message}
            errors[name] = message
            report("failed", f"{name}: {message}")
    return build_snapshot(account_id, region, services), errors
