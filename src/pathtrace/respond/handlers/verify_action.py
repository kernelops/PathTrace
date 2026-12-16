"""Lambda handler: Read the resource again and fail the run if the change is not there.

All the logic is in pathtrace.respond.steps; this file only connects it to the Lambda entry point.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.verify_action(event, runtime.get())
