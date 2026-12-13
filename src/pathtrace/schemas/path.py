"""Path: one attack path from an entry node to a sensitive node. Produced by paths (S4)."""

from typing import Self

from pydantic import AwareDatetime, Field, model_validator

from pathtrace.schemas.common import Contract
from pathtrace.schemas.graph import Edge, EdgeRef, Provenance


class Factors(Contract):
    """Risk-score factors, each between 0 and 1 (plan section 9.4).

    risk = 100 * min(1, E * I * A * (1 + 0.25 * T + 0.5 * O))
    """

    E: float = Field(ge=0, le=1)  # exposure
    I: float = Field(ge=0, le=1)  # noqa: E741  # impact: data sensitivity x privilege
    A: float = Field(ge=0, le=1)  # ease: fewer hops and no credential needed score higher
    T: float = Field(default=0, ge=0, le=1)  # threat intel on the source IP (OTX); 0 never lowers a score
    O: float = Field(default=0, ge=0, le=1)  # noqa: E741  # observed: an edge was used recently by an outsider


class Path(Contract):
    path_id: str
    entry: str  # node id
    target: str  # node id
    edges: list[Edge] = Field(min_length=1)  # in order, from entry to target
    score: float = Field(ge=0, le=100)
    factors: Factors
    best_cut: list[EdgeRef] = Field(default_factory=list)  # cheapest edges whose removal breaks the path
    birth_time: AwareDatetime | None = None  # when the path first existed (provenance)
    completing_event: Provenance | None = None  # the change that completed it (provenance)

    @model_validator(mode="after")
    def _is_a_chain(self) -> Self:
        if self.edges[0].src != self.entry:
            raise ValueError("first edge must start at the entry node")
        if self.edges[-1].dst != self.target:
            raise ValueError("last edge must end at the target node")
        for a, b in zip(self.edges, self.edges[1:], strict=False):
            if a.dst != b.src:
                raise ValueError(f"edges are not connected: {a.dst} then {b.src}")
        return self

    @property
    def conditional(self) -> bool:
        """True when any edge depends on an unresolved condition."""
        return any(e.conditional for e in self.edges)
