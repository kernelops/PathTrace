"""The UI in a real browser: `tests/web/browser_check.py` over the demo workspace.

Each test starts the server and headless Chrome and reads back what was drawn, so each takes about a minute.
They skip when Chrome, `websockets` or the built UI is missing. The same checks run against `data/live` by
hand: `python -m tests.web.browser_check --workspace data/live --scan newest`.
"""

import json

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")
pytest.importorskip("websockets")

from pathtrace.web.app import STATIC  # noqa: E402

from . import browser_check  # noqa: E402
from .cdp import find_chrome  # noqa: E402
from .conftest import DEMO  # noqa: E402

pytestmark = [
    pytest.mark.skipif(find_chrome() is None, reason="no Chrome or Chromium on this machine"),
    pytest.mark.skipif(not (STATIC / "index.html").is_file(), reason="the UI is not built yet"),
]


def run(tmp_path, *flags):
    out = tmp_path / "report.json"
    status = browser_check.main(
        ["--workspace", str(DEMO), "--scan", "vuln", "--json", str(out), "--screens", str(tmp_path), *flags]
    )
    return status, json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}


def test_every_page_draws_and_measures_up_in_both_themes(tmp_path):
    status, report = run(tmp_path, "--no-hostile")
    assert status == 0, report.get("failures")
    assert report["checks_run"] > 1000  # the checks really ran: this is not an empty pass
    facts = report["facts"]
    assert facts["scan"] == "vuln" and facts["ui_built"] is True
    # the charts drew shapes: bars, lines and markers were counted in the DOM
    overview = {c["label"]: c for c in facts["charts Overview"]}
    assert overview["Findings by severity"]["bars"] == 4
    assert [c for c in facts["charts Overview"] if c["kind"] == "lines"][0]["lines"] == 4
    # the merged graph drew the API's nodes and edges, readable, with nothing on top of anything
    counts = facts["merged graph counts"]
    assert counts["drawn_nodes"] == counts["api"]["nodes"] and counts["drawn_edges"] == counts["api"]["edges"]
    assert counts["drawn_nodes"] > 20 and counts["drawn_edges"] > 30
    for theme in ("light", "dark"):
        merged = facts[f"graph merged graph, {theme}"]
        assert merged["node_overlaps"] == 0 and merged["label_overlaps"] == 0 and merged["label_on_node"] == 0
        assert merged["min_label_font_css_px"] >= 11 and merged["min_node_contrast"] >= 4.5
    colours = facts["graph merged theme colours"]
    assert (
        colours["light"] != colours["dark"] and colours["light"]["node_fill"] != colours["dark"]["node_fill"]
    )
    assert facts["merged graph at 100%"]["label_px_on_screen"] >= 11
    # the account graph, the score chart, the provenance time axis and the before and after graphs
    assert facts["account graph counts"]["drawn_nodes"] == facts["account graph counts"]["api"]["nodes"]
    assert facts["Attack paths scatter"]["overlaps"] == 0 and facts["Attack paths scatter"]["dots"] > 10
    assert facts["Provenance timeline"]["lanes"] >= 3
    summary = facts["Verification, top path summary"]
    assert summary["removed"] >= 1 and summary["solid_before"] - summary["solid_after"] == summary["removed"]
    assert summary["before_edges"] == summary["after_edges"]  # removed edges stay in the picture, dashed
    # Response: a row for every run, and the form drove the unchanged gate with both demo executors
    response = facts["Response page"]
    assert (
        response["rows"] == response["api_runs"] == 7 and response["queue"] == 1 and response["undoable"] == 1
    )
    names = [c for c in report["checks"] if c["name"].startswith("Response, demo")]
    assert len(names) > 20 and all(c["ok"] for c in names)
    assert any(c["name"].endswith("Undo works once: a second undo is refused") and c["ok"] for c in names)
    # Auto-response: one node per state plus the four entry nodes, 20 rules and 10 Lambdas
    pipeline = facts["Auto-response pipeline counts"]
    assert pipeline["drawn_nodes"] == pipeline["api_nodes"] == 30 and pipeline["drawn_edges"] > 30
    assert any(c["name"].startswith("Auto-response, Rules: 20 rows") and c["ok"] for c in report["checks"])
    assert any(c["name"].startswith("Auto-response, Lambdas: 10 rows") and c["ok"] for c in report["checks"])
    # MITRE: a cell for every technique, 20 covered techniques, the gap count of the payload
    matrix = facts["MITRE matrix counts"]
    assert matrix["cells"] == matrix["expected_cells"] >= 104 and matrix["columns"] == 12
    assert matrix["covered"] == 20 and matrix["gaps"] == 84
    matrix_colours = facts["theme colours, MITRE matrix"]
    assert matrix_colours["light"]["covered cell fill"] != matrix_colours["dark"]["covered cell fill"]
    pipeline_colours = facts["theme colours, Auto-response pipeline"]
    assert pipeline_colours["light"]["node fill, type"] != pipeline_colours["dark"]["node fill, type"]


def test_hostile_text_stays_text_in_the_browser(tmp_path):
    status, report = run(tmp_path, "--hostile-only")
    assert status == 0, report.get("failures")
    placed = report["facts"]["hostile pass"]["hostile text reached the API"]
    assert len(placed) == 6 and all(placed.values()), (
        placed
    )  # the strings arrived: the DOM check is not vacuous
    assert report["checks_run"] >= 20
