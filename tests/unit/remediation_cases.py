"""Shared set-up for the patch and verifier tests: the synthetic lab with all twelve planted paths."""

import functools
from datetime import UTC, datetime
from pathlib import Path

from pathtrace.patch.baseline import BaselineGenerator
from pathtrace.paths import load_assumed_breach
from pathtrace.schemas import Snapshot
from pathtrace.verify.checks import Verifier
from pathtrace.verify.replay import load_manual
from tests.unit.lab_builder import ALL_PATHS, lab

ROOT = Path(__file__).resolve().parents[2]
REPLAY_FILE = ROOT / "data" / "fixtures" / "replay" / "lab.yaml"
LABS_REPLAY = ROOT / "labs" / "replay_manual.yaml"
BREACH_FILE = ROOT / "labs" / "assumed_breach.yaml"
ACCOUNT = "111122223333"
DATA = "pt-customer-data-suffix"


def make_snapshot(planted=ALL_PATHS, decoys=frozenset()) -> Snapshot:
    return Snapshot(
        collected_at=datetime(2026, 12, 2, tzinfo=UTC),
        region="ap-southeast-2",
        account_hash="0" * 64,
        services=lab(planted, decoys),
    )


@functools.cache
def lab_snapshot() -> Snapshot:
    return make_snapshot()


def breach_names() -> list[str]:
    return load_assumed_breach(BREACH_FILE)


def make_verifier(snapshot: Snapshot | None = None, **kw) -> Verifier:
    kw.setdefault("assumed_breach", breach_names())
    kw.setdefault("replay", load_manual(REPLAY_FILE))
    return Verifier(snapshot or lab_snapshot(), **kw)


@functools.cache
def lab_verifier() -> Verifier:
    """The lab, the hand-written replay list, no AWS checks."""
    return make_verifier()


def generator(verifier: Verifier | None = None) -> BaselineGenerator:
    verifier = verifier or lab_verifier()
    return BaselineGenerator(verifier.snapshot, verifier.before_graph, verifier.replay)


def path_with(*, entry: str, target: str, through: str) -> str:
    """The id of the lab path from `entry` to `target` that goes through the node `through`."""
    for p in lab_verifier().before_paths:
        if p.entry == entry and p.target == target and any(through in (e.src, e.dst) for e in p.edges):
            return p.path_id
    raise LookupError(f"no path {entry} -> {target} through {through}")


def patch(path_id: str, *ops: dict, patch_id: str = "pt-test") -> dict:
    return {
        "patch_id": patch_id,
        "target_path": path_id,
        "generator": "baseline",
        "rationale": "a test patch",
        "ops": list(ops),
    }
