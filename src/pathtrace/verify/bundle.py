"""The evidence bundle for one verified patch (phase S7, task S7.3; build.md Phase 8 step 8).

A directory a reviewer can read without running anything:

    <out>/<patch_id>/
        patch.json          the patch as verified (the 14-operation form)
        verdict.json        V0 to V6, each with its reason, the warnings and the replay-set size
        diff.json           paths removed, added and changed; edges removed and added; what the operations
        touched graph_before.json   the graph before, without raw evidence JSON and without answer-key tags
        graph_after.json    the graph on the patched copy
        paths_before.json   the attack paths before
        paths_after.json    and after
        replay.json         the replay set the verdict was computed against
        manifest.json       SHA-256 of every file above, and the time written

Raw `evidence` JSON and the `planted` tags are left out of the graphs: the first can hold names and text
from the account, and the second is the lab's answer key. The agent transcript, the live re-attack log and the
Reachability Analyzer result are added by later steps (phases S8 and N7) and are listed in the manifest
as `pending`. Graph pictures are not drawn here; the dashboard renders them from the JSON.
"""

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path as FilePath
from typing import Any

from pathtrace.schemas import Edge, EdgeRef, Graph, Path
from pathtrace.verify import replay as replay_set
from pathtrace.verify.checks import Run, Verifier

PENDING = ("agent_transcript.json", "reattack.log", "reachability.json")


def graph_json(graph: Graph) -> dict[str, Any]:
    """The graph for a reader: ids, types and attributes, with no raw evidence and no answer-key labels."""
    return {
        "nodes": [n.model_dump(mode="json", exclude={"evidence", "planted"}) for n in graph.nodes],
        "edges": [
            e.model_dump(mode="json", exclude={"evidence", "planted", "provenance"}) for e in graph.edges
        ],
    }


def _ref(edge: Edge) -> str:
    return f"{edge.type} {edge.src} -> {edge.dst}" + (f" [{edge.key}]" if edge.key else "")


def diff_json(
    before: Graph, after: Graph, before_paths: list[Path], after_paths: list[Path]
) -> dict[str, Any]:
    b_edges = {e.ref(): e for e in before.edges}
    a_edges = {e.ref(): e for e in after.edges}
    b_paths = {p.path_id: p for p in before_paths}
    a_paths = {p.path_id: p for p in after_paths}

    def refs(keys: set[EdgeRef], source: Mapping[EdgeRef, Edge]) -> list[str]:
        return sorted(_ref(source[k]) for k in keys)

    return {
        "paths_removed": sorted(set(b_paths) - set(a_paths)),
        "paths_added": sorted(set(a_paths) - set(b_paths)),
        "paths_changed": sorted(
            pid for pid in set(b_paths) & set(a_paths) if b_paths[pid].score != a_paths[pid].score
        ),
        "edges_removed": refs(set(b_edges) - set(a_edges), b_edges),
        "edges_added": refs(set(a_edges) - set(b_edges), a_edges),
    }


def _write(folder: FilePath, name: str, data: Any) -> str:
    text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_bundle(
    out_dir: str | FilePath, verifier: Verifier, run: Run, *, now: datetime | None = None
) -> FilePath:
    """Write the bundle for a run and return its folder. A run that never applied has nothing to write."""
    if run.patch is None or run.applied is None or run.after_graph is None:
        raise ValueError("there is nothing to bundle: the patch did not apply")
    folder = FilePath(out_dir) / run.patch.patch_id
    folder.mkdir(parents=True, exist_ok=True)
    files: dict[str, Any] = {
        "patch.json": run.patch.model_dump(mode="json"),
        "verdict.json": run.verdict.model_dump(mode="json"),
        "diff.json": diff_json(verifier.before_graph, run.after_graph, verifier.before_paths, run.after_paths)
        | {"touched": sorted({name for op in run.patch.ops for name in op.touches()})},
        "graph_before.json": graph_json(verifier.before_graph),
        "graph_after.json": graph_json(run.after_graph),
        "paths_before.json": [
            p.model_dump(mode="json", exclude={"edges"}) | {"edges": _edge_list(p)}
            for p in verifier.before_paths
        ],
        "paths_after.json": [
            p.model_dump(mode="json", exclude={"edges"}) | {"edges": _edge_list(p)} for p in run.after_paths
        ],
        "replay.json": replay_set.as_dicts(verifier.replay),
    }
    hashes = {name: _write(folder, name, data) for name, data in files.items()}
    manifest = {
        "patch_id": run.patch.patch_id,
        "target_path": run.patch.target_path,
        "written_at": (now or datetime.now(UTC)).isoformat(),
        "passed": run.verdict.passed,
        "complete": run.verdict.complete,
        "sha256": hashes,
        "pending": list(PENDING),
    }
    _write(folder, "manifest.json", manifest)
    return folder


def _edge_list(path: Path) -> list[str]:
    return [_ref(e) for e in path.edges]
