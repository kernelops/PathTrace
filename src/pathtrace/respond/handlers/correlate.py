"""Lambda handler: Join the alert to the uploaded attack paths and re-score them.

All the logic is in pathtrace.respond.steps; this file only connects it to the Lambda entry point.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.correlate_alert(event, runtime.get())
