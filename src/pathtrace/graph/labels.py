"""The one place that reads the `pathtrace:planted` tag.

The tag is the answer key inside the account (plan section 6). The engine copies it onto `Node.planted` and
`Edge.planted` so the evaluation scripts can score results, and it must never use it to decide anything.
`tests/unit/test_no_planted.py` enforces that two ways: no other module may mention the tag, and a graph
built from a snapshot with every tag removed must be identical apart from the `planted` fields.
"""

from collections.abc import Mapping
from typing import Any

from pathtrace.posture.helpers import tags_dict

_TAG = "pathtrace:planted"


def planted_label(tags: Any) -> str | None:
    """The answer-key label on a resource (for example "P1" or "D3"), or None. For scoring only."""
    value = tags_dict(tags).get(_TAG) if not isinstance(tags, Mapping) else tags.get(_TAG)
    return str(value) if value else None


def is_answer_key(name: Any) -> bool:
    """Is this tag key the answer key? For hiding it from a model, never for deciding anything."""
    return name == _TAG
