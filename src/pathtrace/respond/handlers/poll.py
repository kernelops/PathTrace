"""Lambda handler: read CloudTrail in us-east-1 for the IAM and sign-in events (delivery `global`).

Started every minute by a schedule. This account cannot run EventBridge in us-east-1, where those events are
recorded (docs/aws-account-notes.md). All the logic is in pathtrace.respond.pipeline.
"""

from typing import Any

from pathtrace.respond import pipeline, runtime


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return pipeline.poll_once(runtime.get())
