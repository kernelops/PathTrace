"""Posture checks: 25 CIS-aligned configuration checks over a snapshot, and the findings store.

Phase S2 (Suneesh). Checks live in `checks/`, one file each; their metadata is in `rules/posture/`.
"""

from pathtrace.posture.engine import Hit, NotCollected, ScanContext, ScanResult, Skipped, check, run_checks

__all__ = ["Hit", "NotCollected", "ScanContext", "ScanResult", "Skipped", "check", "run_checks"]
