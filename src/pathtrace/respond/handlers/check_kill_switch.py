"""Lambda handler: Step 1 of the workflow: read the kill switch.

All the logic is in pathtrace.respond.steps; this file only connects it to the Lambda entry point.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.check_kill_switch(event, runtime.get())
