"""E9, first half: does ranking alerts by the path they sit on beat ranking by severity? (metric M13)

Plan 16.2: "rank alerts by raw severity and by path-aware score". Count how many of the ten highest alerts are
on a real path. The target is that the path-aware ranking is higher.

* **Raw ranking** orders alerts by the severity the rule gave them, then by time.
* **Path-aware ranking** orders them by the score of the strongest path they are linked to (after the S6
  re-score), then by severity. An alert that is not linked to a path has no path score.
* **On a real path** is decided by the experiment's *truth*, not by the correlator: the set of event ids that
  belong to the scripted attack. So the metric tests the correlator and the ranking against what actually
  happened. Only `creates-edge` and `uses-edge` links count as being on a path; an `adjacent` link is next to
  one, not on it.

The raw ranking has many ties (a rule's severity is one of four values). Putting the on-path alerts first
among equals would flatter it, and putting them last would hurt it, so the report gives the share under the
time tie-break and the *expected* share if ties were broken at random. The second is the fair one.
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import Any

from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.join import Correlated, correlate_all
from pathtrace.correlate.rescore import rank, rescore
from pathtrace.detect.context import Context
from pathtrace.detect.offline import OfflineEngine
from pathtrace.detect.rules import Rule
from pathtrace.enrich.cache import SqliteOtxCache
from pathtrace.enrich.otx import OtxClient
from pathtrace.schemas import Event, Graph
from pathtrace.schemas import Path as AttackPath

TOP = 10
STRICT = ("creates-edge", "uses-edge")


@dataclass(frozen=True)
class Batch:
    """Events and the account context their rules need."""

    events: Sequence[Event]
    context: Context | None = None


@dataclass
class RankedAlert:
    correlated: Correlated
    on_path_truth: bool
    path_score: float | None  # the strongest linked path's score after re-scoring
    linked: bool  # the correlator linked it (strictly) to a path

    @property
    def rule_id(self) -> str:
        return self.correlated.alert.rule_id

    @property
    def raw_key(self) -> int:
        return rank(self.correlated.original_severity)


@dataclass
class RankingResult:
    alerts: list[RankedAlert]
    raw: list[RankedAlert]
    aware: list[RankedAlert]
    k: int

    def _share(self, order: Sequence[RankedAlert]) -> float | None:
        top = order[: self.k]
        return sum(a.on_path_truth for a in top) / len(top) if top else None

    @property
    def raw_share(self) -> float | None:
        return self._share(self.raw)

    @property
    def aware_share(self) -> float | None:
        return self._share(self.aware)

    @property
    def raw_expected_share(self) -> float | None:
        """The share expected if alerts of equal severity were ordered at random."""
        return expected_share(self.alerts, self.k)

    @property
    def truth_total(self) -> int:
        return sum(a.on_path_truth for a in self.alerts)

    @property
    def link_precision(self) -> float | None:
        linked = [a for a in self.alerts if a.linked]
        return sum(a.on_path_truth for a in linked) / len(linked) if linked else None

    @property
    def link_recall(self) -> float | None:
        true = [a for a in self.alerts if a.on_path_truth]
        return sum(a.linked for a in true) / len(true) if true else None

    @property
    def path_aware_wins(self) -> bool | None:
        if self.aware_share is None or self.raw_expected_share is None:
            return None
        return self.aware_share > self.raw_expected_share


def expected_share(alerts: Sequence[RankedAlert], k: int) -> float | None:
    """Expected share of true alerts in the top k when severity ties are broken at random."""
    if not alerts:
        return None
    k = min(k, len(alerts))
    ordered = sorted(alerts, key=lambda a: -a.raw_key)
    expected, taken = 0.0, 0
    for _, group_iter in groupby(ordered, key=lambda a: a.raw_key):
        group = list(group_iter)
        take = min(len(group), k - taken)
        if take <= 0:
            break
        expected += take * sum(a.on_path_truth for a in group) / len(group)
        taken += take
    return expected / k


def detect_and_correlate(
    rules: Sequence[Rule],
    batches: Sequence[Batch],
    paths: Sequence[AttackPath],
    graph: Graph,
    *,
    otx_dir: Path | None = None,
) -> tuple[list[Correlated], list[AttackPath]]:
    """Run the rules on each batch, enrich, join to the paths, and re-score the paths."""
    index = PathIndex.from_graph(list(paths), graph)
    client = OtxClient(SqliteOtxCache(":memory:"), fixtures=otx_dir) if otx_dir else None
    joined: list[Correlated] = []
    for batch in batches:
        detection = OfflineEngine(list(rules), batch.context).run(list(batch.events))
        enriched = [client.enrich(a, list(batch.events)) if client else a for a in detection.alerts]
        joined += correlate_all(enriched, list(batch.events), index)
    after = rescore(list(paths), [c.alert for c in joined])
    return joined, after


def rank_alerts(
    correlated: Sequence[Correlated],
    paths_after: Sequence[AttackPath],
    truth_event_ids: Collection[str],
    k: int = TOP,
) -> RankingResult:
    scores = {p.path_id: p.score for p in paths_after}
    items = []
    for c in correlated:
        strict = [link.path_id for link in c.links if link.relation in STRICT and link.path_id]
        best = max((scores[p] for p in strict if p in scores), default=None)
        items.append(
            RankedAlert(
                c,
                on_path_truth=bool(set(c.alert.event_ids) & set(truth_event_ids)),
                path_score=best,
                linked=bool(strict),
            )
        )
    raw = sorted(items, key=lambda a: (-a.raw_key, a.correlated.alert.time, a.rule_id))
    aware = sorted(
        items,
        key=lambda a: (
            -(a.path_score if a.path_score is not None else -1.0),
            -rank(a.correlated.alert.severity),
            a.correlated.alert.time,
            a.rule_id,
        ),
    )
    return RankingResult(items, raw, aware, k)


def ranking_rows(result: RankingResult) -> list[dict[str, Any]]:
    raw_pos = {id(a): i + 1 for i, a in enumerate(result.raw)}
    aware_pos = {id(a): i + 1 for i, a in enumerate(result.aware)}
    return [
        {
            "rule": a.rule_id,
            "time": a.correlated.alert.time.isoformat(),
            "raw_severity": a.correlated.original_severity.value,
            "severity_after": a.correlated.alert.severity.value,
            "raw_rank": raw_pos[id(a)],
            "path_aware_rank": aware_pos[id(a)],
            "path_score": "" if a.path_score is None else a.path_score,
            "linked_to_path": a.linked,
            "on_path_truth": a.on_path_truth,
        }
        for a in sorted(result.alerts, key=lambda a: aware_pos[id(a)])
    ]
