"""Lambda handler: the $a remediation.

This function's IAM role allows the one change it makes, on resources tagged for the lab only (see the SAM
template). The code refuses any other action, then runs the safeguards of pathtrace.respond.remediations.
"""

from typing import Any

from pathtrace.respond import runtime, steps

ACTION = "start_config_recorder"


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return steps.remediate(event, runtime.get(), ACTION)
