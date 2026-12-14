"""E3: provenance coverage and the path-completing event (plan 16.2; metrics M4 and M5).

Scripted change sequences are run in the lab in different orders, so the truth is known: which change made
each edge of a path possible, and which change completed the path. The provenance resolver (phase N5)
annotates the resulting paths. This module scores its answer against the truth.

    truth.json
    {"scenarios": [{"id": "order-ABC", "path_id": "path-86003668",
                    "completing_event_id": "8d5fc342-...",          # null when the last change predates the
                    trail "edges": [{"src": "internet", "dst": "sg:pt-web", "type": "reaches", "key":
                    "tcp/22",
                               "created_after_trail": true, "event_id": "8d5fc342-..."},
                              {"src": "sg:pt-web", "dst": "ec2:web-server", "type": "attached-to",
                               "key": "shell", "created_after_trail": false, "event_id": null}]}]}

    annotated.json     a list of `Path` documents, as returned by `ProvenanceResolver.annotate`

* **M4** is the share of edges created after the trail started that carry `confirmed` provenance. Edges made
  before the trail cannot be confirmed from it, so they are not in the denominator. Two stricter numbers are
  reported next to it: how many of those confirmations name the right event, and how many edges that predate
  the trail were wrongly marked `confirmed`.
* **M5** is the share of scenarios where the completing event is the right one. The target is 100 percent.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pathtrace.schemas import EdgeRef
from pathtrace.schemas import Path as AttackPath


class TruthError(ValueError):
    """The truth file is not in the documented shape."""


@dataclass(frozen=True)
class EdgeTruth:
    ref: EdgeRef
    after_trail: bool
    event_id: str | None


@dataclass(frozen=True)
class Scenario:
    id: str
    path_id: str
    edges: tuple[EdgeTruth, ...]
    completing_event_id: str | None


@dataclass
class EdgeScore:
    scenario: str
    edge: str
    after_trail: bool
    confidence: str
    confirmed: bool
    correct_event: bool | None  # None when there is no event to compare
    false_confirmed: bool  # a pre-trail edge marked confirmed


@dataclass
class ScenarioScore:
    scenario: str
    path_found: bool
    completing_correct: bool | None
    expected: str | None
    got: str | None


@dataclass
class E3Result:
    edges: list[EdgeScore] = field(default_factory=list)
    scenarios: list[ScenarioScore] = field(default_factory=list)

    @property
    def eligible(self) -> list[EdgeScore]:
        return [e for e in self.edges if e.after_trail]

    @property
    def coverage(self) -> float | None:
        """M4."""
        e = self.eligible
        return sum(x.confirmed for x in e) / len(e) if e else None

    @property
    def correct_event_rate(self) -> float | None:
        e = self.eligible
        return sum(bool(x.correct_event) for x in e) / len(e) if e else None

    @property
    def false_confirmed(self) -> int:
        return sum(e.false_confirmed for e in self.edges)

    @property
    def completing_accuracy(self) -> float | None:
        """M5."""
        s = [x for x in self.scenarios if x.completing_correct is not None]
        return sum(bool(x.completing_correct) for x in s) / len(s) if s else None


def _ref(raw: dict[str, Any], where: str) -> EdgeRef:
    try:
        return EdgeRef(src=raw["src"], dst=raw["dst"], type=raw["type"], key=raw.get("key"))
    except (KeyError, ValueError) as exc:
        raise TruthError(f"{where}: an edge needs src, dst and a known type ({exc})") from exc


def parse_truth(raw: Any) -> list[Scenario]:
    if not isinstance(raw, dict) or not isinstance(raw.get("scenarios"), list):
        raise TruthError("the truth file is a mapping with a list `scenarios`")
    out = []
    for i, item in enumerate(raw["scenarios"]):
        where = f"scenarios[{i}]"
        if not isinstance(item, dict) or not item.get("id") or not item.get("path_id"):
            raise TruthError(f"{where}: needs id and path_id")
        edges = []
        for j, e in enumerate(item.get("edges") or []):
            if "created_after_trail" not in e:
                raise TruthError(f"{where}.edges[{j}]: created_after_trail is required")
            edges.append(
                EdgeTruth(_ref(e, f"{where}.edges[{j}]"), bool(e["created_after_trail"]), e.get("event_id"))
            )
        if not edges:
            raise TruthError(f"{where}: no edges")
        out.append(
            Scenario(str(item["id"]), str(item["path_id"]), tuple(edges), item.get("completing_event_id"))
        )
    if len({s.id for s in out}) != len(out):
        raise TruthError("two scenarios have the same id")
    return out


def load_truth(path: str | Path) -> list[Scenario]:
    return parse_truth(json.loads(Path(path).read_text(encoding="utf-8")))


def load_annotated(path: str | Path) -> list[AttackPath]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise TruthError("the annotated paths file is a list of Path documents")
    return [AttackPath.model_validate(p) for p in raw]


def run_e3(scenarios: Sequence[Scenario], annotated: Sequence[AttackPath]) -> E3Result:
    by_id = {p.path_id: p for p in annotated}
    result = E3Result()
    for sc in scenarios:
        path = by_id.get(sc.path_id)
        by_ref = {e.ref(): e for e in path.edges} if path else {}
        for truth in sc.edges:
            edge = by_ref.get(truth.ref)
            prov = edge.provenance if edge else None
            confidence = prov.confidence if prov else "missing"
            confirmed = confidence == "confirmed"
            correct = None
            if truth.event_id is not None:
                correct = confirmed and prov is not None and prov.event_id == truth.event_id
            result.edges.append(
                EdgeScore(
                    sc.id,
                    f"{truth.ref.type} {truth.ref.src} -> {truth.ref.dst}"
                    + (f" ({truth.ref.key})" if truth.ref.key else ""),
                    truth.after_trail,
                    confidence,
                    confirmed,
                    correct,
                    confirmed and not truth.after_trail,
                )
            )
        got = path.completing_event.event_id if path and path.completing_event else None
        if path is None:
            ok: bool | None = False
        else:
            ok = got == sc.completing_event_id
        result.scenarios.append(ScenarioScore(sc.id, path is not None, ok, sc.completing_event_id, got))
    return result


def edge_rows(result: E3Result) -> list[dict[str, object]]:
    return [
        {
            "scenario": e.scenario,
            "edge": e.edge,
            "created_after_trail": e.after_trail,
            "confidence": e.confidence,
            "confirmed": e.confirmed,
            "correct_event": "" if e.correct_event is None else e.correct_event,
            "false_confirmed": e.false_confirmed,
        }
        for e in result.edges
    ]


def scenario_rows(result: E3Result) -> list[dict[str, object]]:
    return [
        {
            "scenario": s.scenario,
            "path_found": s.path_found,
            "completing_correct": "" if s.completing_correct is None else s.completing_correct,
            "expected_event": s.expected or "",
            "got_event": s.got or "",
        }
        for s in result.scenarios
    ]
