"""Lambda handler: events from the SQS queue that the EventBridge rules feed (delivery `regional`).

Returns the batch's failures, so one bad message goes back to the queue (and after three tries to the
dead-letter queue) without the rest of its batch. All the logic is in pathtrace.respond.pipeline.
"""

from typing import Any

from pathtrace.respond import pipeline, runtime


def handler(event: dict[str, Any], _context: object) -> dict[str, Any]:
    return pipeline.handle_batch(runtime.get(), event)
