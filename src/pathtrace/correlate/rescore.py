"""Re-scoring paths when an alert shows one in use (phase S6, task S6.1; plan sections 9.4 and 11.2).

Lambda-safe: standard library plus `pathtrace.schemas`.

The formula is the one in `pathtrace.paths.score`:

    risk = 100 * min(1, E * I * A * (1 + 0.25 * T + 0.5 * O))

and this module sets the two factors that only live activity can set:

* **T, threat.** `min(1, log10(1 + pulses) / 2)` for the OTX pulse count of the source address of an alert
  that created or used an edge of the path.
* **O, observed.** 1 when an alert used an edge of the path within the last 24 hours. Every detection rule
  fires on something outside the normal baseline, so a `uses-edge` alert is, by construction, use by someone
  outside it.

Two guarantees, both tested:

* **A score never goes down.** T and O only ever move up (`max` of the old and the new value), and the new
  score is never below the old one. An address with no pulses leaves T at 0. No pulses is not "safe".
* **OTX never creates or removes a path.** The same paths come back, in the same set, with only `factors`,
  `score` and the order changed.

`paths.score` is not imported because it pulls in the graph package. A test checks that the two copies of the
formula agree.
"""

import math
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from pathtrace.schemas import Alert, Factors, Path, Severity

OBSERVATION_WINDOW = timedelta(hours=24)
SEVERITY_ORDER = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
BANDS = ((75, Severity.CRITICAL), (50, Severity.HIGH), (25, Severity.MEDIUM), (0, Severity.LOW))


def threat_factor(pulses: int) -> float:
    return min(1.0, math.log10(1 + max(0, pulses)) / 2)


def risk(f: Factors) -> float:
    return 100 * min(1.0, f.E * f.I * f.A * (1 + 0.25 * f.T + 0.5 * f.O))


def band(score: float) -> Severity:
    return next(severity for floor, severity in BANDS if score >= floor)


def rank(severity: Severity) -> int:
    return SEVERITY_ORDER.index(severity)


def rescore(paths: Sequence[Path], alerts: Iterable[Alert], *, now: datetime | None = None) -> list[Path]:
    """The paths with T and O raised by correlated alerts, highest score first.

    Alerts must already carry `path_links` (see `correlate.join`). `now` bounds the 24-hour window for O;
    leave it out to count every alert, which is what a replay of old events wants.
    """
    threat: dict[str, float] = {}
    observed: dict[str, float] = {}
    for alert in alerts:
        for link in alert.path_links:
            if link.relation not in ("uses-edge", "creates-edge"):
                continue
            if alert.otx is not None and alert.otx.pulses > 0:
                threat[link.path_id] = max(threat.get(link.path_id, 0.0), threat_factor(alert.otx.pulses))
            if link.relation == "uses-edge" and (now is None or now - alert.time <= OBSERVATION_WINDOW):
                observed[link.path_id] = 1.0
    out: list[Path] = []
    for path in paths:
        t = max(path.factors.T, threat.get(path.path_id, 0.0))
        o = max(path.factors.O, observed.get(path.path_id, 0.0))
        if (t, o) == (path.factors.T, path.factors.O):
            out.append(path)
            continue
        factors = path.factors.model_copy(update={"T": round(t, 4), "O": o})
        score = max(path.score, round(risk(factors), 2))
        out.append(path.model_copy(update={"factors": factors, "score": score}))
    return sorted(out, key=lambda p: (-p.score, p.conditional, p.path_id))
