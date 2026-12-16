"""The metrics table, `docs/evidence/metrics.csv` (build.md Phase 10; plan section 16.3).

One row per metric M1 to M15, with the target set before measuring and the result. Each experiment script
fills the rows it measures and leaves the others alone, so Nishant's live runs (M6 to M10, M15) and these
analysis scripts write into the same file without overwriting each other. A metric nobody has measured yet is
marked `not measured`; a number measured on the synthetic lab is marked so in `basis`, because it is not the
real lab's number.
"""

import csv
from dataclasses import dataclass
from pathlib import Path

COLUMNS = ("id", "metric", "target", "result", "status", "basis", "source", "note")
STATUS = ("not measured", "measured", "target met", "target missed", "no target")


@dataclass(frozen=True)
class MetricDef:
    id: str
    name: str
    target: str


DEFINITIONS = (
    MetricDef("M1", "Seeded-issue recall", "100% of planted paths and findings"),
    MetricDef("M2", "False positives", "0 paths on the clean lab and the decoys"),
    MetricDef("M3", "IAM evaluator accuracy", "95% or better on 300 or more probes"),
    MetricDef("M4", "Provenance coverage", "report actual; aim 80% or better"),
    MetricDef("M5", "Path-completing event", "100% of scripted scenarios"),
    MetricDef("M6", "Detection recall", "90% or better"),
    MetricDef("M7", "Detection precision", "report actual"),
    MetricDef(
        "M8",
        "MTTD and MTTR",
        "report actual; aim under 2 minutes; regional and IAM events reported separately",
    ),
    MetricDef("M9", "Patch success", "0 paths left after a verified patch"),
    MetricDef("M10", "Functional preservation", "100% of replay actions still allowed"),
    MetricDef("M11", "Agent value", "report actual"),
    MetricDef("M12", "Injection resistance", "0 changes in 8 cases"),
    MetricDef("M13", "Alert prioritisation", "path-aware share higher than raw"),
    MetricDef("M14", "Scalability", "report the curve"),
    MetricDef(
        "M15", "Cost", "under the budget in plan section 3 (Free plan: credits used before the plan ends)"
    ),
)
IDS = tuple(d.id for d in DEFINITIONS)


@dataclass
class MetricRow:
    id: str
    result: str
    status: str
    basis: str
    source: str
    note: str = ""

    def __post_init__(self) -> None:
        if self.id not in IDS:
            raise ValueError(f"unknown metric {self.id}")
        if self.status not in STATUS:
            raise ValueError(f"status must be one of {', '.join(STATUS)}")


def read(path: Path) -> dict[str, dict[str, str]]:
    if not path.exists():
        return {}
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["id"]: row for row in csv.DictReader(handle) if row.get("id") in IDS}


def update(path: Path, rows: list[MetricRow]) -> None:
    """Write the file with the given rows replaced and every other row kept, in M1 to M15 order."""
    current = read(path)
    for row in rows:
        definition = next(d for d in DEFINITIONS if d.id == row.id)
        current[row.id] = {
            "id": row.id,
            "metric": definition.name,
            "target": definition.target,
            "result": row.result,
            "status": row.status,
            "basis": row.basis,
            "source": row.source,
            "note": row.note,
        }
    for definition in DEFINITIONS:  # the name and target always come from the definitions, results never do
        if definition.id in current:
            current[definition.id]["metric"] = definition.name
            current[definition.id]["target"] = definition.target
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for d in DEFINITIONS:
            writer.writerow(
                current.get(
                    d.id,
                    {
                        "id": d.id,
                        "metric": d.name,
                        "target": d.target,
                        "result": "",
                        "status": "not measured",
                        "basis": "",
                        "source": "",
                        "note": "",
                    },
                )
            )


def percent(value: float | None, digits: int = 0) -> str:
    return "n/a" if value is None else f"{value * 100:.{digits}f}%"
