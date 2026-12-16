"""The integrity gate: confirm the CloudTrail log files were not tampered with before trusting any
provenance built from them (plan section 10, the `validated` flag). CloudTrail's log-file validation
is a client-side digest check exposed only through the AWS CLI, so this shells out to it.

If validation does not pass (or cannot run), provenance is still produced, but no edge is labelled
`confirmed`; the strongest label becomes `inferred`.
"""

from __future__ import annotations

import subprocess
from datetime import datetime


def validate_window(trail_arn: str, start: datetime, profile: str | None = None) -> bool:
    """True if `aws cloudtrail validate-logs` reports no problems from `start` to now."""
    cmd = [
        "aws",
        "cloudtrail",
        "validate-logs",
        "--trail-arn",
        trail_arn,
        "--start-time",
        start.strftime("%Y-%m-%dT%H:%M:%SZ"),
    ]
    if profile:
        cmd += ["--profile", profile]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    # validate-logs prints a summary; any "could not be validated" / "invalid" line means failure.
    bad = ("invalid", "could not be validated", "tampered", "missing")
    text = (result.stdout + result.stderr).lower()
    return not any(word in text for word in bad)
