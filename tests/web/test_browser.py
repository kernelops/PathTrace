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
    assert report["checks_run"] > 150  # the checks really ran: this is not an empty pass
    facts = report["facts"]
    assert facts["scan"] == "vuln" and facts["ui_built"] is True
    # the charts drew shapes: bars, lines and markers were counted in the DOM
    overview = {c["label"]: c for c in facts["charts Overview"]}
    assert overview["Findings by severity"]["bars"] == 4
    assert [c for c in facts["charts Overview"] if c["kind"] == "lines"][0]["lines"] == 4


def test_hostile_text_stays_text_in_the_browser(tmp_path):
    status, report = run(tmp_path, "--hostile-only")
    assert status == 0, report.get("failures")
    placed = report["facts"]["hostile pass"]["hostile text reached the API"]
    assert len(placed) == 6 and all(placed.values()), (
        placed
    )  # the strings arrived: the DOM check is not vacuous
    assert report["checks_run"] >= 20
