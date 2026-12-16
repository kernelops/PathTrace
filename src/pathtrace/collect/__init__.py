"""Boto3 collector plugins, event collector, snapshot writer, sweeper.

Phase N4 (Nishant). See docs/build.md Phase 3.

Each plugin reads one AWS service read-only and returns its raw JSON under the exact keys the posture
checks and graph builder consume, so a snapshot of the real account behaves identically to the
synthetic fixtures the analysis code was tested on.
"""

from pathtrace.collect.base import REGISTRY, plugin
from pathtrace.collect.runner import collect_account
from pathtrace.collect.store import account_hash, build_snapshot, write_snapshot

__all__ = [
    "REGISTRY",
    "account_hash",
    "build_snapshot",
    "collect_account",
    "plugin",
    "write_snapshot",
]
