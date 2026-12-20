"""The engine must never use the `pathtrace:planted` tag to decide anything (build.md Phase 4, step 4).

The tag is the answer key inside the account. If the engine read it, a result could look right because it
peeked, not because it found the weakness. Two kinds of test enforce this:

1. static: no code outside `graph/labels.py` (the one place that copies the tag for scoring) mentions the tag,
   and the graph builder only copies `planted` onto nodes and edges, never branches on it;
2. behavioural: build the graph from a snapshot, build it again with every planted tag removed and again with
   every tag scrambled, and the graphs and paths are identical apart from the `planted` fields.
"""

import ast
import copy
import json
import pathlib
from typing import Any

import pytest

from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Snapshot
from tests.unit.lab_builder import ALL_DECOYS, ALL_PATHS, DECOY_BREACH, VULN_BREACH, lab

SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "pathtrace"
LABELS = SRC / "graph" / "labels.py"
BUILDER = SRC / "graph" / "build.py"
BREACH = VULN_BREACH + DECOY_BREACH
TAG = "pathtrace:planted"


def code_only(path: pathlib.Path) -> tuple[list[str], list[tuple[int, str]]]:
    """(string literals, attribute reads) in real code. Comments and docstrings are not code."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    literals = [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings
    ]
    reads = [
        (n.lineno, n.attr)
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load)
    ]
    return literals, reads


def test_only_labels_py_mentions_the_planted_tag_in_code():
    offenders = []
    for path in SRC.rglob("*.py"):
        if path == LABELS:
            continue
        literals, _ = code_only(path)
        if any(TAG in text for text in literals):
            offenders.append(path.relative_to(SRC).as_posix())
    assert offenders == []


def test_nothing_but_the_builder_reads_a_planted_attribute():
    readers = []
    for path in SRC.rglob("*.py"):
        _, reads = code_only(path)
        readers += [f"{path.relative_to(SRC).as_posix()}:{line}" for line, attr in reads if attr == "planted"]
    # The builder reads `.planted` of a node only to give an edge the same label. The web UI shows the tag,
    # read-only, next to a path: its one reader is `lab_tag` in web/payloads/paths.py, and the behavioural
    # test below still shows that no result depends on the tag.
    assert [r for r in readers if not r.startswith(("graph/build.py:", "web/payloads/paths.py:"))] == [], (
        readers
    )
    assert len([r for r in readers if r.startswith("web/")]) == 1, readers


def test_the_builder_only_copies_planted_and_never_branches_on_it():
    tree = ast.parse(BUILDER.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.While, ast.Assert)):
            assert "planted" not in ast.dump(node.test), f"build.py line {node.lineno} branches on planted"
        if isinstance(node, ast.Compare):
            assert "planted" not in ast.dump(node), f"build.py line {node.lineno} compares planted"


def scrub(services: dict[str, Any], mode: str) -> dict[str, Any]:
    """Remove or scramble every planted tag, wherever it sits in the snapshot."""

    def walk(value: Any) -> Any:
        if isinstance(value, list):
            out = []
            for item in value:
                if isinstance(item, dict) and item.get("Key") == TAG:
                    if mode == "scramble":
                        out.append({"Key": TAG, "Value": "ZZ-misleading"})
                    continue
                out.append(walk(item))
            return out
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(json.loads(json.dumps(services)))


def blank_planted(obj: Any) -> Any:
    """The same structure with every `planted` field emptied and the tag itself dropped from evidence."""
    if isinstance(obj, dict):
        return {k: (None if k == "planted" else blank_planted(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [blank_planted(i) for i in obj if not (isinstance(i, dict) and i.get("Key") == TAG)]
    return obj


def analyse(services):
    snapshot = Snapshot(
        collected_at="2026-12-02T15:00:00Z", region="ap-southeast-2", account_hash="0" * 64, services=services
    )
    engine = AttackPathEngine(assumed_breach=BREACH)
    graph = engine.build(snapshot)
    return graph, engine.find_paths(graph)


@pytest.fixture(scope="module")
def baseline():
    services = lab(ALL_PATHS, ALL_DECOYS)
    graph, paths = analyse(copy.deepcopy(services))
    return services, graph, paths


def test_the_snapshot_really_carries_planted_tags(baseline):
    services, graph, _ = baseline
    assert TAG in json.dumps(services)
    assert any(n.planted for n in graph.nodes)  # and they are copied for scoring


@pytest.mark.parametrize("mode", ["remove", "scramble"])
def test_the_graph_and_paths_do_not_depend_on_the_tag(baseline, mode):
    services, graph, paths = baseline
    other_graph, other_paths = analyse(scrub(services, mode))
    assert blank_planted(json.loads(other_graph.model_dump_json())) == blank_planted(
        json.loads(graph.model_dump_json())
    )
    assert blank_planted([json.loads(p.model_dump_json()) for p in other_paths]) == blank_planted(
        [json.loads(p.model_dump_json()) for p in paths]
    )


def test_removing_the_tags_empties_the_planted_fields(baseline):
    services, _, _ = baseline
    graph, _ = analyse(scrub(services, "remove"))
    assert not any(n.planted for n in graph.nodes) and not any(e.planted for e in graph.edges)


def test_scrambled_tags_are_copied_as_labels_but_change_no_decision(baseline):
    services, graph, paths = baseline
    other_graph, other_paths = analyse(scrub(services, "scramble"))
    assert {n.planted for n in other_graph.nodes if n.planted} == {"ZZ-misleading"}
    assert [p.path_id for p in other_paths] == [p.path_id for p in paths]
    assert [p.score for p in other_paths] == [p.score for p in paths]
