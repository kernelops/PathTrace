"""The risk score (plan section 9.4), with every factor returned.

    risk = 100 * min(1, E * I * A * (1 + 0.25 * T + 0.5 * O))

    E exposure   internet 1.0 | external principal 0.7 | assumed-breach identity (internal) 0.4
    I impact     sensitivity (pii 1.0, internal 0.6, public 0.3) x privilege (read 0.7, write 0.9, admin 1.0)
    A ease       1 / (1 + 0.15 * (hops - 1)) x the weakest authentication factor on the path (SSH needs a
                 credential, 0.7; an open API, 1.0)
    T threat     min(1, log10(1 + OTX pulses) / 2) for the source address of related activity (phase S6)
    O observed   1 if an edge of the path was used in the last 24 h by someone outside its baseline (phase S6)

Worked example, path P1: E 1.0, I 1.0 x 0.9, A 1 / (1 + 0.15 x 3) x 0.7 = 0.483, so base 0.435 and the static
score is 43. With T = 0.557 and O = 1 the score is 71.
"""

import math
from collections.abc import Sequence

from pathtrace.graph.sensitivity import WEIGHT
from pathtrace.schemas import Edge, Factors, Node, Severity

EXPOSURE = {"internet": 1.0, "external": 0.7, "assumed-breach": 0.4}
PRIVILEGE = {"read": 0.7, "write": 0.9, "admin": 1.0}
BANDS = ((75, Severity.CRITICAL), (50, Severity.HIGH), (25, Severity.MEDIUM), (0, Severity.LOW))


def exposure(entry: Node) -> float:
    return EXPOSURE.get(str(entry.attrs.get("entry")), EXPOSURE["assumed-breach"])


def impact(target: Node, last: Edge) -> float:
    sensitivity = WEIGHT.get(str(target.attrs.get("sensitivity")), 0.0)
    return sensitivity * PRIVILEGE.get(str(last.attrs.get("privilege", "read")), PRIVILEGE["read"])


def ease(edges: Sequence[Edge]) -> float:
    hops = len(edges)
    auth = min((float(e.attrs.get("auth", 1.0)) for e in edges), default=1.0)
    return auth / (1 + 0.15 * (hops - 1))


def factors(
    entry: Node, edges: Sequence[Edge], target: Node, *, threat: float = 0.0, observed: float = 0.0
) -> Factors:
    return Factors(
        E=exposure(entry),
        I=round(impact(target, edges[-1]), 4),
        A=round(ease(edges), 4),
        T=threat,
        O=observed,
    )


def risk(f: Factors) -> float:
    """The 0 to 100 score for a set of factors."""
    return 100 * min(1.0, f.E * f.I * f.A * (1 + 0.25 * f.T + 0.5 * f.O))


def threat_factor(pulses: int) -> float:
    """T from the number of OTX pulses that list the source address. No pulses gives 0, never a negative."""
    return min(1.0, math.log10(1 + max(0, pulses)) / 2)


def band(score: float) -> Severity:
    return next(severity for floor, severity in BANDS if score >= floor)
