"""The dashboard's saved graphs and fixes (`pathtrace precompute`), path labels and the interactive charts."""

import json
import shutil
from pathlib import Path

import pytest

from pathtrace.dashboard import charts, views
from pathtrace.dashboard.precompute import precompute
from pathtrace.dashboard.workspace import Workspace

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
SSH = "path-86003668"


@pytest.fixture
def ws_root(tmp_path):
    root = tmp_path / "ws"
    shutil.copytree(DEMO, root)
    return root


def test_without_a_cache_folder_nothing_is_written(ws_root):
    Workspace(ws_root).scan("vuln")
    assert not (ws_root / "cache").exists()


def test_a_cache_folder_keeps_the_graph_and_the_next_open_skips_building_it(ws_root, monkeypatch):
    (ws_root / "cache").mkdir()
    first = Workspace(ws_root).scan("vuln")
    assert (ws_root / "cache" / "vuln.graph.json").is_file()

    from pathtrace.paths import AttackPathEngine

    def refuse(self, snapshot):
        raise AssertionError("the graph should come from the cache")

    monkeypatch.setattr(AttackPathEngine, "build", refuse)
    second = Workspace(ws_root).scan("vuln")
    assert [p.model_dump() for p in second.paths] == [p.model_dump() for p in first.paths]


def test_a_changed_snapshot_makes_the_cache_stale(ws_root):
    (ws_root / "cache").mkdir()
    ws = Workspace(ws_root)
    before = ws.fingerprint("vuln")
    snapshot = ws_root / "snapshots" / "vuln.json"
    data = json.loads(snapshot.read_text(encoding="utf-8"))
    data["region"] = "eu-west-1"
    snapshot.write_text(json.dumps(data), encoding="utf-8")
    assert Workspace(ws_root).fingerprint("vuln") != before
    assert ws.fingerprint("vuln", with_replay=True) != before


def test_precompute_saves_every_fix_and_the_pages_read_it_without_recomputing(ws_root, monkeypatch):
    done = precompute(ws_root, scans=["vuln"], workers=2, progress=lambda line: None)
    ws = Workspace(ws_root)
    assert done["vuln"] == len(ws.scan("vuln").paths)
    assert (ws_root / "cache" / "vuln.fixes.json").is_file()

    def refuse(*args, **kwargs):
        raise AssertionError("the saved fix should be used")

    monkeypatch.setattr(views, "compute_verification", refuse)
    monkeypatch.setattr(views, "compute_propose_fix", refuse)
    monkeypatch.setattr(views, "remediation", refuse)
    data = views.verification(ws, "vuln", SSH)
    assert data["verified"] and len(data["checks"]) == 7 and data["removed"]
    assert views.propose_fix(ws, "vuln", SSH)["verified"]
    assert views.bundle_zip(ws, "vuln", SSH)[:2] == b"PK"  # a zip of the saved bundle


def test_precompute_skips_a_scan_whose_fixes_are_current(ws_root):
    precompute(ws_root, scans=["clean"], workers=1, progress=lambda line: None)
    lines: list[str] = []
    assert precompute(ws_root, scans=["clean"], workers=1, progress=lines.append) == {"clean": 0}
    assert any("already saved" in line for line in lines)


def test_paths_are_named_by_their_route_without_the_account_number():
    assert views.short_name("s3:pt-customer-data-123456789012") == "s3:pt-customer-data"
    labels = views.path_labels(Workspace(DEMO), "vuln")
    assert len(labels) == 24 and all("→" in label and "hops" in label for label in labels.values())


def test_the_chain_marks_the_cut_and_the_removed_edges():
    ws = Workspace(DEMO)
    path = ws.scan("vuln").path(SSH)
    cut = path.best_cut[0]
    data = views.chain(ws, "vuln", SSH)
    assert [n["x"] for n in data["nodes"]] == list(range(len(data["nodes"])))
    assert data["nodes"][0]["role"] == "entry" and data["nodes"][-1]["role"] == "target"
    assert [e["status"] for e in data["edges"]].count("cut") == 1
    after = views.chain(ws, "vuln", SSH, removed=[[cut.src, cut.dst, cut.type, cut.key]])
    assert "removed" in [e["status"] for e in after["edges"]]


def test_the_merged_graph_holds_every_path_and_lists_the_paths_through_a_node():
    ws = Workspace(DEMO)
    merged = views.attack_graph(ws, "vuln")
    assert merged["paths_through"]["internet"]
    assert {e["status"] for e in merged["edges"]} <= {"cut", "normal"}
    assert all(n["kind"] in charts.KIND_COLOURS for n in merged["nodes"])


def test_the_charts_are_valid_vega_lite_and_a_click_is_read_back():
    ws = Workspace(DEMO)
    for chart in (
        charts.graph(views.attack_graph(ws, "vuln"), labels=False, selectable=True),
        charts.graph(views.chain(ws, "vuln", SSH)),
        charts.severity_bars({"critical": 1, "high": 0, "medium": 2, "low": 0}),
    ):
        chart.to_dict(validate=True)

    class Event:
        selection = {"node": [{"id": "internet"}]}

    assert charts.selected_node(Event()) == "internet" and charts.selected_node(object()) is None


def test_the_precompute_command(ws_root, capsys):
    from pathtrace.cli import main

    assert main(["precompute", "--workspace", str(ws_root), "--scan", "clean", "--workers", "1"]) == 0
    assert "clean: saved" in capsys.readouterr().out
    assert (ws_root / "cache" / "clean.fixes.json").is_file()
