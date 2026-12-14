"""How much does the ranking of attack paths depend on the weights of the risk score? (build.md Phase 10
step 2)

    risk = 100 * min(1, E * I * A * (1 + 0.25 * T + 0.5 * O))        (paths/score.py, plan section 9.4)

Each weight is varied by plus and minus 50 percent, one at a time, and the paths are ranked again. The report
says whether the top five change, as a set and in order, and how far the whole ranking moves (Kendall's tau
against the default ranking, 1.0 meaning identical).

The weights in `paths/score.py` are constants, not parameters, so this module has its own copy of the
formula that takes them as an argument. `rescore` at the default weights must give every path exactly the
score the engine gave it; the tests check that, so the copy cannot drift without a failing test.

Paths that tie are ordered by path id, the way the engine does, so a swap between two tied paths is an
artefact. The top-five set is the number to rely on, and the order is shown for completeness.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import combinations

from pathtrace.graph.sensitivity import WEIGHT as SENSITIVITY
from pathtrace.paths.score import EXPOSURE, PRIVILEGE
from pathtrace.schemas import Graph
from pathtrace.schemas import Path as AttackPath

TOP = 5
SWING = (0.5, 1.5)
HOP_PENALTY = 0.15
THREAT_WEIGHT = 0.25
OBSERVED_WEIGHT = 0.5


@dataclass(frozen=True)
class Weights:
    exposure: Mapping[str, float] = field(default_factory=lambda: dict(EXPOSURE))
    privilege: Mapping[str, float] = field(default_factory=lambda: dict(PRIVILEGE))
    sensitivity: Mapping[str, float] = field(default_factory=lambda: dict(SENSITIVITY))
    hop_penalty: float = HOP_PENALTY
    threat: float = THREAT_WEIGHT
    observed: float = OBSERVED_WEIGHT

    def names(self) -> list[str]:
        return [
            *(f"exposure.{k}" for k in self.exposure),
            *(f"privilege.{k}" for k in self.privilege),
            *(f"sensitivity.{k}" for k in self.sensitivity),
            "hop_penalty",
            "threat",
            "observed",
        ]

    def scaled(self, name: str, factor: float) -> "Weights":
        group, _, key = name.partition(".")
        if group in ("exposure", "privilege", "sensitivity"):
            table: dict[str, float] = dict(getattr(self, group))
            if key not in table:
                raise KeyError(name)
            table[key] = table[key] * factor
            if group == "exposure":
                return replace(self, exposure=table)
            if group == "privilege":
                return replace(self, privilege=table)
            return replace(self, sensitivity=table)
        if name == "hop_penalty":
            return replace(self, hop_penalty=self.hop_penalty * factor)
        if name == "threat":
            return replace(self, threat=self.threat * factor)
        if name == "observed":
            return replace(self, observed=self.observed * factor)
        raise KeyError(name)


def rescore(path: AttackPath, graph: Graph, w: Weights) -> float:
    """The path's score under other weights. T and O are the values stored on the path."""
    nodes = {n.id: n for n in graph.nodes}
    entry, target, last = nodes[path.entry], nodes[path.target], path.edges[-1]
    e = w.exposure.get(str(entry.attrs.get("entry")), w.exposure["assumed-breach"])
    sens = w.sensitivity.get(str(target.attrs.get("sensitivity")), 0.0)
    priv = w.privilege.get(str(last.attrs.get("privilege", "read")), w.privilege["read"])
    impact = round(sens * priv, 4)
    auth = min((float(x.attrs.get("auth", 1.0)) for x in path.edges), default=1.0)
    ease = round(auth / (1 + w.hop_penalty * (len(path.edges) - 1)), 4)
    f = path.factors
    return round(100 * min(1.0, e * impact * ease * (1 + w.threat * f.T + w.observed * f.O)), 2)


def ranking(paths: Sequence[AttackPath], graph: Graph, w: Weights) -> list[tuple[str, float]]:
    scored = [(p.path_id, rescore(p, graph, w), p.conditional) for p in paths]
    scored.sort(key=lambda s: (-s[1], s[2], s[0]))
    return [(pid, score) for pid, score, _ in scored]


def kendall_tau(a: Sequence[str], b: Sequence[str]) -> float:
    """Rank correlation of two orderings of the same items: 1.0 identical, -1.0 reversed."""
    position = {item: i for i, item in enumerate(b)}
    pairs = list(combinations(a, 2))
    if not pairs:
        return 1.0
    concordant = sum(position[x] < position[y] for x, y in pairs)
    return (2 * concordant - len(pairs)) / len(pairs)


@dataclass
class Variation:
    weight: str
    factor: float
    top_set_changed: bool
    top_order_changed: bool
    tau: float
    entered: list[str]
    left: list[str]
    top_score_change: float  # change in the highest score


@dataclass
class SensitivityResult:
    baseline: list[tuple[str, float]]
    variations: list[Variation]
    top: int = TOP

    @property
    def top_set_changes(self) -> list[Variation]:
        return [v for v in self.variations if v.top_set_changed]

    @property
    def min_tau(self) -> float:
        return min((v.tau for v in self.variations), default=1.0)

    @property
    def stable(self) -> bool:
        return not self.top_set_changes


def _variants(w: Weights) -> Iterator[tuple[str, float, Weights]]:
    for name in w.names():
        for factor in SWING:
            yield name, factor, w.scaled(name, factor)


def run_sensitivity(
    paths: Sequence[AttackPath], graph: Graph, base: Weights | None = None, *, top: int = TOP
) -> SensitivityResult:
    base = base or Weights()
    reference = ranking(paths, graph, base)
    ref_ids = [pid for pid, _ in reference]
    ref_top = ref_ids[:top]
    out = []
    for name, factor, weights in _variants(base):
        order = ranking(paths, graph, weights)
        ids = [pid for pid, _ in order]
        out.append(
            Variation(
                weight=name,
                factor=factor,
                top_set_changed=set(ids[:top]) != set(ref_top),
                top_order_changed=ids[:top] != ref_top,
                tau=round(kendall_tau(ref_ids, ids), 4),
                entered=[p for p in ids[:top] if p not in ref_top],
                left=[p for p in ref_top if p not in ids[:top]],
                top_score_change=round(order[0][1] - reference[0][1], 2) if order else 0.0,
            )
        )
    return SensitivityResult(reference, out, top)


def rows(result: SensitivityResult) -> list[dict[str, object]]:
    return [
        {
            "weight": v.weight,
            "factor": v.factor,
            "top_set_changed": v.top_set_changed,
            "top_order_changed": v.top_order_changed,
            "kendall_tau": v.tau,
            "entered_top": ";".join(v.entered),
            "left_top": ";".join(v.left),
        }
        for v in result.variations
    ]
