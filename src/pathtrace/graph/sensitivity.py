"""Which data is sensitive, and how much (plan section 9.4, factor I).

A data node is a *target* for path search only when it is classified. Classification comes from, in order:

1. the `data-classification` tag on the bucket, table, secret or snapshot;
2. a regex sample of the data, when the collector supplies one (`Sample` on the bucket or table entry);
3. a default for kinds of data that are sensitive by nature: secrets, EBS snapshots and images.

A Macie result can be added later as a third source. Buckets and tables with no tag and no sample are not
classified, so they are not targets: tag your data.

Classes and their weight in the risk score: `pii` 1.0, `internal` 0.6, `public` 0.3.
"""

import re
from collections.abc import Iterable, Mapping
from typing import Any

from pathtrace.posture.helpers import tags_dict

TAG_KEY = "data-classification"
WEIGHT: dict[str, float] = {"pii": 1.0, "internal": 0.6, "public": 0.3}

_TAG_VALUES = {
    "pii": "pii",
    "sensitive": "pii",
    "restricted": "pii",
    "confidential": "internal",
    "internal": "internal",
    "private": "internal",
    "public": "public",
}

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def from_tag(tags: Any) -> str | None:
    """`pii`, `internal` or `public` from the data-classification tag, or None."""
    value = tags_dict(tags).get(TAG_KEY)
    return _TAG_VALUES.get(value.strip().lower()) if value else None


def luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        n = int(char)
        if index % 2 == 1:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def classify_sample(sample: str | Iterable[str] | None) -> str | None:
    """`pii` when the sample holds a valid card number, a social security number or several emails."""
    if not sample:
        return None
    text = sample if isinstance(sample, str) else "\n".join(sample)
    for match in _CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            return "pii"
    if _SSN.search(text) or len(set(_EMAIL.findall(text))) >= 3:
        return "pii"
    return None


def classify(entry: Mapping[str, Any], tags_key: str = "Tags", default: str | None = None) -> str | None:
    """Classify one bucket, table, secret or snapshot entry from a snapshot."""
    return (
        from_tag(entry.get(tags_key) or entry.get("TagSet"))
        or classify_sample(entry.get("Sample"))
        or default
    )
