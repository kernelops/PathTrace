"""Lambda handler: GET /approve?id=... and GET /deny?id=... behind a Cognito JWT authorizer.

All the logic is in pathtrace.respond.steps.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.approve_callback(event, runtime.get())
