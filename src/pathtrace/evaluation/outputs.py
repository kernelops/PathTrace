"""Where the experiments read from and write to, and the small helpers they share (phase S10)."""

import csv
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from pathtrace.dashboard.workspace import REPO
from pathtrace.normalise import load_snapshot
from pathtrace.schemas import Snapshot
from pathtrace.verify import replay as replay_set
from pathtrace.verify.checks import Verifier

DEMO = REPO / "data" / "fixtures" / "demo"
KEY = REPO / "data" / "fixtures" / "eval" / "answer_key_synthetic.yaml"
EVIDENCE = REPO / "docs" / "evidence"
METRICS_CSV = EVIDENCE / "metrics.csv"
DEFAULT_OUT = REPO / "eval" / "out"


def write_csv(path: Path, rows: Sequence[Mapping[str, Any]], columns: Sequence[str] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    names = list(columns or (rows[0].keys() if rows else []))
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=names, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return path


def write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def load_labs(folder: Path = DEMO / "snapshots") -> dict[str, Snapshot]:
    """The three labs by name, from `<folder>/vuln.json`, `nearmiss.json` and `clean.json`."""
    labs = {}
    for name in ("vuln", "nearmiss", "clean"):
        file = folder / f"{name}.json"
        if file.exists():
            labs[name] = load_snapshot(file)
    if "vuln" not in labs:
        raise FileNotFoundError(f"no vuln.json in {folder}")
    return labs


def verifier_factory(
    breach: Sequence[str], replay_file: Path | None = DEMO / "replay.yaml"
) -> Callable[[Snapshot], Verifier]:
    items = replay_set.load_manual(replay_file) if replay_file and replay_file.exists() else []
    return lambda snapshot: Verifier(snapshot, assumed_breach=list(breach), replay=items)
