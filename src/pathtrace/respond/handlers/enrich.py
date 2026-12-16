"""Lambda handler: Add OTX context to the alert (never fails the run).

All the logic is in pathtrace.respond.steps; this file only connects it to the Lambda entry point.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.enrich(event, runtime.get())
