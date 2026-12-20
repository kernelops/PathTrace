"""Load and check the ATT&CK subset and the mapping tables in `rules/mitre/`.

Both loaders are cached, and both refuse a file that could lie quietly: a technique id in the wrong form, a
parent that is missing, a mapping to a technique the dataset does not hold (ATT&CK has revoked it, so the
dataset leaves it out), a row that is neither sourced nor marked as an assumption, or a path, check or
escalation rule that is missing or listed twice.
"""

import json
import re
from functools import cache
from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pathtrace.schemas.graph import EdgeType

REPO = Path(__file__).resolve().parents[3]
MITRE_DIR = REPO / "rules" / "mitre"
ATTACK_FILE = MITRE_DIR / "attack-iaas.json"

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")

Source = Literal["rule", "script", "attack-text", "judgement"]
# A row that is not an assumption has to rest on one of these. `judgement` is for assumptions only.
SOURCED = ("rule", "script", "attack-text")

PATH_IDS = tuple(f"P{i}" for i in range(1, 13))
CHECK_IDS = tuple(f"C{i:02d}" for i in range(1, 26))
ESCALATION_IDS = tuple(f"E{i}" for i in range(1, 9))


class AttackData(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: dict[str, str]
    tactics: tuple[dict[str, str], ...]
    techniques: tuple[dict[str, Any], ...]

    @property
    def by_id(self) -> dict[str, dict[str, Any]]:
        return {t["id"]: t for t in self.techniques}

    @property
    def tactic_names(self) -> dict[str, str]:
        """Tactic shortname to display name, in matrix order."""
        return {t["shortname"]: t["name"] for t in self.tactics}


class Entry(BaseModel):
    """One technique a row maps to, and why."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique: str
    source: Source
    assumption: bool
    basis: str = Field(min_length=1)
    reason: str | None = None

    @field_validator("technique")
    @classmethod
    def _id(cls, value: str) -> str:
        if not TECHNIQUE_ID.match(value):
            raise ValueError(f"{value!r} is not an ATT&CK technique id")
        return value

    @model_validator(mode="after")
    def _sourced_or_assumed(self) -> "Entry":
        if self.assumption and not (self.reason and self.reason.strip()):
            raise ValueError(f"{self.technique}: an assumption needs a reason")
        if not self.assumption and self.source not in SOURCED:
            raise ValueError(f"{self.technique}: a row that is not an assumption needs a source in {SOURCED}")
        return self


class Match(BaseModel):
    """A matcher on one graph edge (graph.yml)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    edge_type: tuple[str, ...]
    src_type: tuple[str, ...] = ()
    dst_type: tuple[str, ...] = ()
    attrs: dict[str, Any] = Field(default_factory=dict)

    @field_validator("edge_type", "src_type", "dst_type", mode="before")
    @classmethod
    def _listed(cls, value: Any) -> Any:
        return (value,) if isinstance(value, str) else value

    @field_validator("edge_type")
    @classmethod
    def _known(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        unknown = [v for v in values if v not in get_args(EdgeType)]
        if not values or unknown:
            raise ValueError(f"unknown edge type {unknown or values!r}")
        return values


class Row(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    title: str
    techniques: tuple[Entry, ...] = ()
    reason: str | None = None  # why `techniques` is empty
    note: str | None = None
    match: Match | None = None  # graph.yml edge rows only

    @model_validator(mode="after")
    def _empty_needs_reason(self) -> "Row":
        if not self.techniques and not (self.reason and self.reason.strip()):
            raise ValueError(f"{self.id}: a row with no technique needs a reason")
        return self


class Mappings(BaseModel):
    model_config = ConfigDict(frozen=True)

    paths: dict[str, Row]
    escalation: dict[str, Row]
    edges: tuple[Row, ...]
    checks: dict[str, Row]


def _read(name: str) -> Any:
    return yaml.safe_load((MITRE_DIR / name).read_text(encoding="utf-8"))


def _rows(name: str, data: Any, expected: tuple[str, ...] | None) -> list[Row]:
    if not isinstance(data, list):
        raise ValueError(f"{name}: expected a list of rows")
    try:
        rows = [Row.model_validate(r) for r in data]
    except ValueError as exc:
        raise ValueError(f"{name}: {exc}") from exc
    ids = [r.id for r in rows]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ValueError(f"{name}: listed twice: {duplicates}")
    if expected is not None and set(ids) != set(expected):
        missing, extra = sorted(set(expected) - set(ids)), sorted(set(ids) - set(expected))
        raise ValueError(f"{name}: missing {missing}, unexpected {extra}")
    return rows


@cache
def load_attack() -> AttackData:
    """The committed ATT&CK subset, checked."""
    raw = json.loads(ATTACK_FILE.read_text(encoding="utf-8"))
    data = AttackData(
        source=raw["source"], tactics=tuple(raw["tactics"]), techniques=tuple(raw["techniques"])
    )
    shortnames = [t["shortname"] for t in data.tactics]
    for tactic in data.tactics:
        if not TACTIC_ID.match(tactic["id"]):
            raise ValueError(f"{ATTACK_FILE.name}: {tactic['id']!r} is not a tactic id")
    if len(set(shortnames)) != len(shortnames):
        raise ValueError(f"{ATTACK_FILE.name}: a tactic is listed twice")
    ids = [t["id"] for t in data.techniques]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{ATTACK_FILE.name}: a technique is listed twice")
    known = set(ids)
    for tech in data.techniques:
        if not TECHNIQUE_ID.match(tech["id"]):
            raise ValueError(f"{ATTACK_FILE.name}: {tech['id']!r} is not a technique id")
        if tech["parent"] is not None and tech["parent"] not in known:
            raise ValueError(
                f"{ATTACK_FILE.name}: {tech['id']} has a parent {tech['parent']} that is missing"
            )
        unknown = [t for t in tech["tactics"] if t not in shortnames]
        if unknown:
            raise ValueError(f"{ATTACK_FILE.name}: {tech['id']} names unknown tactics {unknown}")
    return data


@cache
def load_mappings() -> Mappings:
    """The three mapping tables, checked against the ATT&CK subset."""
    graph = _read("graph.yml")
    if not isinstance(graph, dict) or set(graph) != {"escalation", "edges"}:
        raise ValueError("graph.yml: expected the keys 'escalation' and 'edges'")
    edge_rows = _rows("graph.yml edges", graph["edges"], None)
    if any(r.match is None for r in edge_rows):
        raise ValueError("graph.yml: every edge row needs a match")
    mappings = Mappings(
        paths={r.id: r for r in _rows("attack_paths.yml", _read("attack_paths.yml"), PATH_IDS)},
        escalation={r.id: r for r in _rows("graph.yml escalation", graph["escalation"], ESCALATION_IDS)},
        edges=tuple(edge_rows),
        checks={r.id: r for r in _rows("posture_checks.yml", _read("posture_checks.yml"), CHECK_IDS)},
    )
    known = load_attack().by_id
    every = [
        *mappings.paths.values(),
        *mappings.escalation.values(),
        *mappings.edges,
        *mappings.checks.values(),
    ]
    missing = sorted({e.technique for row in every for e in row.techniques} - set(known))
    if missing:
        raise ValueError(
            f"rules/mitre: not in {ATTACK_FILE.name} (missing, revoked or deprecated): {missing}"
        )
    return mappings
