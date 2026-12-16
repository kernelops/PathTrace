"""Lambda handler: store the task token, email an approval link, and leave the workflow waiting.

Invoked with waitForTaskToken, so its return value is ignored: the workflow continues when the approval
endpoint calls send_task_success or send_task_failure. All the logic is in pathtrace.respond.steps.
"""

from typing import Any

from pathtrace.respond import runtime, steps


def handler(event: dict[str, Any], _context: object) -> None:
    steps.request_approval(event, runtime.get())
