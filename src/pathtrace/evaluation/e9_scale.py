"""E9, second half: how the engine scales (metric M14).

Plan 16.2: "time the engine on synthetic accounts" of 1k, 10k and 50k nodes, and report the curve. The
accounts come from `synth.scaled_snapshot`. For each size this module times the two steps separately:
building the graph (which asks the IAM evaluator about every principal and target) and searching it for
attack paths.

The engine builds the graph in time that grows faster than the size of the account. Rather than wait days
for a 10k-node run, the sizes that fit a time budget are measured, a power law `time = a * nodes ** b` is
fitted to them, and the larger sizes are *predicted* from it. The report must keep the two apart: a measured
point is a measurement, a predicted one is an extrapolation from a fit, and the fit says nothing about what
happens outside the sizes it was fitted on.
"""

import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from pathtrace.evaluation.synth import scaled_snapshot
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Snapshot

TARGET_SIZES = (1_000, 10_000, 50_000)
LADDER = (100, 200, 400, 800, 1_000)
DEFAULT_BUDGET_S = 120.0


@dataclass
class Point:
    kind: str  # "measured" or "predicted"
    nodes: int
    edges: int | None
    paths: int | None
    build_s: float
    search_s: float
    units: int | None = None

    @property
    def total_s(self) -> float:
        return self.build_s + self.search_s


@dataclass(frozen=True)
class PowerLaw:
    a: float
    b: float
    points: int

    def predict(self, n: float) -> float:
        return self.a * n**self.b


def fit_power_law(xs: Sequence[float], ys: Sequence[float]) -> PowerLaw | None:
    """Least squares on log-log. Needs two points with different x and positive y."""
    pairs = [(math.log(x), math.log(y)) for x, y in zip(xs, ys, strict=True) if x > 0 and y > 0]
    if len({p[0] for p in pairs}) < 2:
        return None
    mx = sum(p[0] for p in pairs) / len(pairs)
    my = sum(p[1] for p in pairs) / len(pairs)
    sxx = sum((p[0] - mx) ** 2 for p in pairs)
    b = sum((p[0] - mx) * (p[1] - my) for p in pairs) / sxx
    return PowerLaw(math.exp(my - b * mx), b, len(pairs))


def _run(snapshot: Snapshot, breach: Sequence[str]) -> tuple[int, int, int, float, float]:
    engine = AttackPathEngine(assumed_breach=breach)
    t0 = time.perf_counter()
    graph = engine.build(snapshot)
    t1 = time.perf_counter()
    paths = engine.find_paths(graph)
    t2 = time.perf_counter()
    return len(graph.nodes), len(graph.edges), len(paths), t1 - t0, t2 - t1


@dataclass
class ScaleResult:
    measured: list[Point]
    predicted: list[Point]
    build_fit: PowerLaw | None
    search_fit: PowerLaw | None
    nodes_per_unit: float
    skipped: list[int]  # ladder sizes left out because the fit said they would exceed the budget

    @property
    def points(self) -> list[Point]:
        return [*self.measured, *self.predicted]


def run_scale(
    base: Snapshot,
    breach: Sequence[str],
    *,
    ladder: Sequence[int] = LADDER,
    targets: Sequence[int] = TARGET_SIZES,
    budget_s: float = DEFAULT_BUDGET_S,
    exposed_every: int = 20,
    log: Callable[[str], None] = lambda _: None,
) -> ScaleResult:
    base_nodes, base_edges, base_paths, bt, st = _run(base, breach)
    measured = [Point("measured", base_nodes, base_edges, base_paths, bt, st, 0)]
    probe_units = 10
    nodes, edges, paths, bt, st = _run(
        scaled_snapshot(base, probe_units, exposed_every=exposed_every), breach
    )
    per_unit = (nodes - base_nodes) / probe_units
    measured.append(Point("measured", nodes, edges, paths, bt, st, probe_units))
    skipped: list[int] = []
    for target in sorted(ladder):
        units = max(1, round((target - base_nodes) / per_unit))
        if any(m.units == units for m in measured):
            continue
        fit = fit_power_law([m.nodes for m in measured], [m.build_s + m.search_s for m in measured])
        if fit and fit.predict(target) > budget_s * 1.5 and len(measured) >= 3:
            skipped.append(target)
            log(f"skipping {target}: predicted {fit.predict(target):.0f} s is over the budget")
            continue
        log(f"measuring about {target} nodes ({units} units)")
        nodes, edges, paths, bt, st = _run(scaled_snapshot(base, units, exposed_every=exposed_every), breach)
        measured.append(Point("measured", nodes, edges, paths, bt, st, units))
        if bt + st > budget_s:
            log(f"stopping at {nodes} nodes: {bt + st:.0f} s is over the budget")
            break
    usable = [m for m in measured if m.units]  # leave out the unscaled base: too small to time well
    build_fit = fit_power_law([m.nodes for m in usable], [m.build_s for m in usable])
    search_fit = fit_power_law([m.nodes for m in usable], [m.search_s for m in usable])
    predicted = []
    for n in targets:
        if build_fit is None or search_fit is None:
            continue
        if any(abs(m.nodes - n) <= 0.1 * n for m in measured):
            continue
        predicted.append(Point("predicted", n, None, None, build_fit.predict(n), search_fit.predict(n)))
    return ScaleResult(measured, predicted, build_fit, search_fit, per_unit, skipped)


def rows(result: ScaleResult) -> list[dict[str, object]]:
    return [
        {
            "kind": p.kind,
            "nodes": p.nodes,
            "edges": "" if p.edges is None else p.edges,
            "paths": "" if p.paths is None else p.paths,
            "build_seconds": round(p.build_s, 3),
            "search_seconds": round(p.search_s, 3),
            "total_seconds": round(p.total_s, 3),
        }
        for p in result.points
    ]


def human(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.1f} s"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.0f} days"
