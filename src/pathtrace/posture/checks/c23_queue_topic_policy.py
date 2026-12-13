"""C23: an SQS queue or SNS topic policy allows a public principal.

Reads `messaging.queues` (each with `QueueArn` and a decoded `Policy`) and `messaging.topics`
(`TopicArn`, `Policy`). A statement counts when it allows `*` with no narrowing condition.
"""

from collections.abc import Iterator, Mapping
from typing import Any

from pathtrace.posture.engine import Hit, NotCollected, ScanContext, check
from pathtrace.posture.helpers import as_list, has_restricting_condition, is_public_principal, statements

_MISSING = object()


def _public(policy: object) -> list[Mapping[str, Any]]:
    return [
        st
        for st in statements(policy)
        if st.get("Effect") == "Allow" and is_public_principal(st) and not has_restricting_condition(st)
    ]


@check("C23")
def queue_or_topic_is_public(ctx: ScanContext) -> Iterator[Hit]:
    queues = ctx.optional("messaging", "queues", _MISSING)
    topics = ctx.optional("messaging", "topics", _MISSING)
    if queues is _MISSING and topics is _MISSING:
        raise NotCollected("'messaging.queues' and 'messaging.topics' are not in the snapshot")
    for kind, items, arn_key in (("queue", queues, "QueueArn"), ("topic", topics, "TopicArn")):
        for item in as_list(None if items is _MISSING else items):
            bad = _public(item.get("Policy"))
            if bad:
                yield Hit(item[arn_key], {"kind": kind, "statements": bad})
