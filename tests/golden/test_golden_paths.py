"""Golden tests: the graph and paths for each fixture are stored, and any change shows up as a diff to review.

If a change is intended, regenerate the files and read the diff before committing it:

    PATHTRACE_UPDATE_GOLDEN=1 pytest tests/golden

The golden file keeps what matters for review: the edges of the graph (type, key, conditional, cost and
fix hint) and, for each path, its route, score, factors and cut. It leaves out the evidence, which is large.
"""

import json
import os
import pathlib
from typing import Any

import pytest

from pathtrace.normalise import load_snapshot
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Graph, Path, Snapshot
from tests.unit.lab_builder import ALL_DECOYS, ALL_PATHS, DECOY_BREACH, VULN_BREACH, lab

ROOT = pathlib.Path(__file__).resolve().parents[2]
HANDMADE = ROOT / "data" / "fixtures" / "handmade"
GOLDEN = pathlib.Path(__file__).resolve().parent / "data"


def synthetic(planted, decoys) -> Snapshot:
    return Snapshot(
        collected_at="2026-12-02T15:00:00Z",
        region="ap-southeast-2",
        account_hash="0" * 64,
        services=lab(planted, decoys),
    )


# name -> (snapshot, assumed-breach identities)
CASES: dict[str, tuple[Any, tuple[str, ...]]] = {
    "p1": (lambda: load_snapshot(HANDMADE / "p1.json"), ()),
    "p6": (lambda: load_snapshot(HANDMADE / "p6.json"), ("dev-priya",)),
    "d1": (lambda: load_snapshot(HANDMADE / "d1.json"), ()),
    "lab_vuln": (lambda: synthetic(ALL_PATHS, frozenset()), VULN_BREACH),
    "lab_clean": (lambda: synthetic(frozenset(), frozenset()), VULN_BREACH),
    "lab_nearmiss": (lambda: synthetic(frozenset(), ALL_DECOYS), VULN_BREACH + DECOY_BREACH),
}


def summarise(graph: Graph, paths: list[Path]) -> dict[str, Any]:
    return {
        "nodes": [[n.id, n.type, n.attrs.get("entry"), n.attrs.get("sensitivity")] for n in graph.nodes],
        "edges": [
            [e.src, e.type, e.key, e.dst, e.conditional, e.attrs.get("fix_cost"), e.attrs.get("fix")]
            for e in graph.edges
        ],
        "paths": [
            {
                "entry": p.entry,
                "target": p.target,
                "route": [[e.type, e.key, e.dst] for e in p.edges],
                "score": p.score,
                "factors": p.factors.model_dump(),
                "conditional": p.conditional,
                "cut": [[c.type, c.src, c.dst, c.key] for c in p.best_cut],
            }
            for p in paths
        ],
    }


@pytest.mark.parametrize("name", sorted(CASES))
def test_graph_and_paths_match_the_golden_file(name):
    make, breach = CASES[name]
    engine = AttackPathEngine(assumed_breach=breach)
    graph = engine.build(make())
    actual = summarise(graph, engine.find_paths(graph))

    path = GOLDEN / f"{name}.json"
    if os.environ.get("PATHTRACE_UPDATE_GOLDEN"):
        GOLDEN.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    assert path.exists(), f"no golden file for {name}: run with PATHTRACE_UPDATE_GOLDEN=1 and review it"
    assert actual == json.loads(path.read_text(encoding="utf-8"))


def test_the_golden_files_say_what_the_plan_says():
    """A reader should not have to trust the code: the stored P1 result is the plan's worked example."""
    stored = json.loads((GOLDEN / "p1.json").read_text(encoding="utf-8"))
    [path] = stored["paths"]
    assert path["entry"] == "internet" and path["target"] == "s3:pt-customer-data-suffix"
    assert round(path["score"]) == 43
    assert path["cut"] == [["reaches", "internet", "sg:pt-web", "tcp/22"]]
    assert json.loads((GOLDEN / "d1.json").read_text(encoding="utf-8"))["paths"] == []
    assert json.loads((GOLDEN / "lab_clean.json").read_text(encoding="utf-8"))["paths"] == []
    assert json.loads((GOLDEN / "lab_nearmiss.json").read_text(encoding="utf-8"))["paths"] == []
