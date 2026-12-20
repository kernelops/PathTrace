"""What each page shows, as JSON-ready dicts.

Each module holds plain functions over a `Workspace` (and the approval gate where a page needs it). They reuse
`pathtrace.dashboard.views` wherever it already returns the data and add fields only where the views drop
something a page needs. Text that came from the account is passed through unchanged: the UI shows it as plain
text and never as markup.
"""

import json
import math
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any

from pathtrace.dashboard.views import NODE_KIND

EVIDENCE_LIMIT = 20_000  # bytes of evidence JSON sent for one finding, edge or node


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def planted_tags(value: str | None) -> list[str]:
    """The lab answer-key tags on a node or edge: 'P1.P2.P11' becomes ['P1', 'P2', 'P11']. Display only."""
    return [tag for tag in (value or "").split(".") if tag]


def kind_of(node_type: str) -> str:
    return NODE_KIND.get(node_type, "other")


def evidence_fields(evidence: Any, limit: int = EVIDENCE_LIMIT) -> dict[str, Any]:
    """The evidence itself when it fits in `limit` bytes, else a cut-off text preview and `truncated`."""
    text = json.dumps(evidence, default=str)
    if len(text.encode("utf-8")) <= limit:
        return {"evidence": evidence, "evidence_bytes": len(text), "evidence_truncated": False}
    return {
        "evidence": None,
        "evidence_bytes": len(text),
        "evidence_truncated": True,
        "evidence_preview": text[:limit],
    }


def stats(values: Sequence[float]) -> dict[str, float | int] | None:
    """n, mean, median, p95 (nearest rank), min and max of the values, in the unit they come in."""
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    middle = ordered[n // 2] if n % 2 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2
    p95 = ordered[min(n, max(1, math.ceil(round(0.95 * n, 9)))) - 1]
    return {
        "n": n,
        "mean": round(sum(ordered) / n, 3),
        "median": round(middle, 3),
        "p95": round(p95, 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
    }


def histogram(
    values: Iterable[float], *, low: float = 0, high: float = 100, bins: int = 10
) -> list[dict[str, Any]]:
    """Counts per equal-width bin; the top edge belongs to the last bin."""
    width = (high - low) / bins
    counts = [0] * bins
    for value in values:
        counts[min(bins - 1, max(0, int((value - low) // width)))] += 1
    return [{"from": low + i * width, "to": low + (i + 1) * width, "count": c} for i, c in enumerate(counts)]
