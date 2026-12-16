"""Lambda handler: Close the run: save it, publish MTTD and MTTR, send the email.

All the logic is in pathtrace.respond.steps; this file only connects it to the Lambda entry point.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.notify(event, runtime.get())
