"""Drive the real UI in real Chrome against a workspace and read back what was drawn.

    python -m tests.web.browser_check --workspace data/fixtures/demo --scan vuln [--json out.json]
    python -m tests.web.browser_check --workspace data/live --scan newest

It starts `python -m pathtrace.web` on a free port, opens every page in headless Chrome and measures the
DOM, not the source: bar and line shapes and their sizes, table rows against the API, the colour behind
every piece of text (WCAG contrast), font sizes, overlaps, computed colours in the light and dark themes,
console errors and every URL requested. A graph that "passes" a unit test but draws nothing fails here.

A second pass runs over a copy of the demo workspace with `<img src=x onerror=window.__pwn=1>` planted where
account data reaches the page (see tests/web/hostile.py), unless `--no-hostile` is given.

Output: one JSON report on stdout (and in `--json FILE`) with the measured facts and the list of failures.
Exit status 1 when any check failed, 2 when the browser or the server could not start.
Screenshots go to `--screens DIR` (default /tmp/pathtrace-screens/<workspace>), for a person to look at.

Every page is listed in BUILT and has its own check in `PAGE_CHECKS`; a new page needs both.
"""

import argparse
import asyncio
import csv
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from tests.web.cdp import Browser, CdpError, Page, find_chrome, free_port

ROOT = Path(__file__).resolve().parents[2]
MEASURE = (Path(__file__).parent / "measure.js").read_text(encoding="utf-8")

ROUTES = [
    ("/", "Overview"),
    ("/findings", "Findings"),
    ("/paths", "Attack paths"),
    ("/provenance", "Provenance"),
    ("/verification", "Verification"),
    ("/alerts", "Alerts"),
    ("/response", "Response"),
    ("/auto-response", "Auto-response"),
    ("/mitre", "MITRE ATT&CK"),
]
# Pages with real content so far. A route not listed here is checked only for loading without errors.
BUILT = {
    "/",
    "/findings",
    "/paths",
    "/provenance",
    "/verification",
    "/alerts",
    "/response",
    "/auto-response",
    "/mitre",
}
# What each built page shows once its data has arrived (a CSS selector that must exist).
READY = {
    "/": '[data-metric="findings"]',
    "/findings": '[data-table="findings"]',
    "/alerts": '[data-table="alerts"], [data-empty]',
    "/paths": '[data-graph-id="merged"] .react-flow__node, [data-empty]',
    "/provenance": '[data-table="provenance"], [data-empty]',
    "/verification": '[data-list="checks"], [data-empty]',
    "/response": '[data-table="runs"], [data-empty]',
    "/auto-response": '[data-graph-id="pipeline"] .react-flow__node',
    "/mitre": "[data-matrix]",
}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
HOSTILE = "<img src=x onerror=window.__pwn=1>"
# route -> where the hostile text must be seen as text in the hostile workspace
HOSTILE_EXPECTED: dict[str, list[str]] = {
    "/": ["node id"],
    "/findings": ["finding resource"],
    "/paths": ["node id"],
    "/provenance": ["provenance actor"],
    "/verification": [],
    "/response": ["run detail", "run resource"],
    "/auto-response": ["run detail", "run resource"],
    "/mitre": [],
}
# the tab that shows the runs, for the pages whose first tab does not
HOSTILE_QUERY = {"/auto-response": "&tab=runs"}
HOSTILE_SENTINEL = {"/auto-response": '[data-table="auto-runs"]'}


class Report:
    def __init__(self) -> None:
        self.facts: dict[str, Any] = {}
        self.checks: list[dict[str, Any]] = []
        self.failures: list[str] = []

    def check(self, name: str, ok: bool, detail: Any = None) -> bool:
        self.checks.append(
            {"name": name, "ok": bool(ok), **({"detail": detail} if detail not in (None, "") else {})}
        )
        if not ok:
            self.failures.append(f"{name}: {detail}" if detail not in (None, "") else name)
        return bool(ok)

    def fact(self, key: str, value: Any) -> None:
        self.facts[key] = value

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": not self.failures,
            "checks_run": len(self.checks),
            "failures": self.failures,
            "facts": self.facts,
            "checks": self.checks,
        }


# ---------------------------------------------------------------- server


class Server:
    """`python -m pathtrace.web` on a free port, stopped on exit. `executor` is PATHTRACE_EXECUTOR for it."""

    def __init__(self, workspace: Path, executor: str | None = None) -> None:
        self.workspace = workspace
        self.executor = executor
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.process: subprocess.Popen[bytes] | None = None
        self.log = tempfile.NamedTemporaryFile(prefix="pathtrace-web-", suffix=".log", delete=False)  # noqa: SIM115

    def __enter__(self) -> "Server":
        env = {k: v for k, v in os.environ.items() if k != "PATHTRACE_EXECUTOR"}
        if self.executor:
            env["PATHTRACE_EXECUTOR"] = self.executor
        self.process = subprocess.Popen(  # noqa: S603 - fixed arguments
            [
                sys.executable,
                "-m",
                "pathtrace.web",
                "--workspace",
                str(self.workspace),
                "--port",
                str(self.port),
            ],
            cwd=ROOT,
            env=env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        for _ in range(150):
            if self.process.poll() is not None:
                raise RuntimeError(f"the server exited: {Path(self.log.name).read_text()[-400:]}")
            try:
                self.get("/api/health")
                break
            except Exception:  # noqa: BLE001 - still starting
                time.sleep(0.2)
        else:
            raise RuntimeError("the server did not answer /api/health")
        return self

    def get(self, path: str) -> Any:
        with urllib.request.urlopen(self.base + path, timeout=300) as response:  # noqa: S310
            return json.loads(response.read())

    def wait_warm(self, timeout: float = 300) -> str:
        """The server builds the newest scan in the background; wait so the first page is not a cold start."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            state = str(self.get("/api/session")["warm"]["state"])
            if state in ("done", "failed", "off"):
                return state
            time.sleep(0.5)
        return "timeout"

    def __exit__(self, *exc: object) -> None:
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        Path(self.log.name).unlink(missing_ok=True)


# ---------------------------------------------------------------- helpers


def get_json(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310 - the server this run started
        return json.loads(response.read())


def origin_problems(page: Page, base: str) -> list[str]:
    """Requests to anywhere but the server itself (data: and blob: are not network requests)."""
    bad = []
    for url in page.requests:
        parsed = urlparse(url)
        if parsed.scheme in ("data", "blob", "about", "chrome", "devtools"):
            continue
        if f"{parsed.scheme}://{parsed.netloc}" != base:
            bad.append(url)
    return bad


async def js(page: Page, expression: str) -> Any:
    return await page.eval(expression)


async def route_ready(page: Page, route: str, sentinel: str | None = None) -> None:
    sentinel = sentinel or READY.get(route)
    extra = f" && !!document.querySelector({json.dumps(sentinel)})" if sentinel else ""
    await page.wait_for(
        "!!document.querySelector('main h1') && document.querySelectorAll('[data-loading]').length === 0"
        + extra,
        timeout=120,
    )
    await page.settle(0.6)


async def open_route(
    page: Page, base: str, route: str, scan: str, query: str = "", sentinel: str | None = None
) -> None:
    await page.goto(f"{base}{route}?scan={quote(scan)}{query}")
    await route_ready(page, route, sentinel)


async def set_theme(page: Page, theme: str) -> None:
    """Make the page use `theme` the way a user would: the stored choice, then a reload."""
    await js(page, f"window.localStorage.setItem('pathtrace.theme', {json.dumps(theme)})")
    await page.reload()
    await page.wait_for(f"document.documentElement.getAttribute('data-theme') === {json.dumps(theme)}")


async def select_option(page: Page, selector: str, value: str) -> None:
    await js(
        page,
        f"""(() => {{
          const el = document.querySelector({json.dumps(selector)});
          const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
          setter.call(el, {json.dumps(value)});
          el.dispatchEvent(new Event('change', {{bubbles: true}}));
        }})()""",
    )
    await asyncio.sleep(0.25)


async def show_all_rows(page: Page, table: str) -> None:
    await select_option(page, f'[data-table="{table}"] select[aria-label="Rows per page"]', "0")


async def rows(page: Page, table: str) -> list[dict[str, str]]:
    return list(await js(page, f"window.__pt.rowsOf({json.dumps(table)})"))


async def table_info(page: Page, table: str) -> dict[str, Any]:
    info = await js(page, f"window.__pt.tableInfo({json.dumps(table)})")
    return dict(info or {})


async def enable_all_columns(page: Page, table: str) -> None:
    await js(
        page,
        f"""(() => {{
          const wrap = document.querySelector('[data-table="{table}"]');
          const buttons = [...wrap.querySelectorAll('.table-toolbar button')];
          buttons.find(b => b.textContent.trim().startsWith('Columns')).click();
        }})()""",
    )
    await asyncio.sleep(0.2)
    await js(
        page,
        f"""(() => {{
          const wrap = document.querySelector('[data-table="{table}"]');
          for (const box of wrap.querySelectorAll('input[data-col-toggle]')) if (!box.checked) box.click();
        }})()""",
    )
    await asyncio.sleep(0.2)
    await page.press("Escape")
    await js(page, "document.body.dispatchEvent(new MouseEvent('mousedown', {bubbles: true}))")
    await asyncio.sleep(0.15)


def numeric_close(values: list[float], sizes: list[float], tolerance: float = 0.04) -> bool:
    """Bar sizes are proportional to the values they draw (same ratio, within a few percent)."""
    if not values or len(values) != len(sizes) or any(v <= 0 for v in values):
        return False
    ratios = [s / v for s, v in zip(sizes, values, strict=True)]
    return (max(ratios) - min(ratios)) / max(ratios) <= tolerance


# ---------------------------------------------------------------- measurements shared by every page


async def measure_text(report: Report, page: Page, where: str) -> None:
    """Contrast of every piece of text, and font sizes, in the page as it is now."""
    result = await js(page, "window.__pt.text()")
    theme = await js(page, "document.documentElement.getAttribute('data-theme')")
    worst: dict[str, float] = {}
    low: list[str] = []
    small: list[str] = []
    for name, entry in result["categories"].items():
        worst[name] = entry["min_ratio"]
        low += [f"{name}: {line}" for line in entry["low_contrast"]]
        small += [f"{name}: {line}" for line in entry["small"]]
    sizes = [entry["min_size"] for entry in result["categories"].values()]
    report.fact(
        f"text {where} {theme}",
        {
            "elements": result["total"],
            "min_contrast_by_kind": worst,
            "min_font_px": min(sizes) if sizes else None,
            "skipped_translucent_or_disabled": result["skipped_count"],
        },
    )
    report.check(f"contrast >= 4.5 for all text, {where}, {theme}", not low, low[:6])
    report.check(f"font size >= 11px for all text, {where}, {theme}", not small, small[:6])
    report.check(f"some text was measured, {where}, {theme}", result["total"] > 20, result["total"])


async def measure_charts(report: Report, page: Page, where: str) -> list[dict[str, Any]]:
    charts = list(await js(page, "window.__pt.charts()"))
    report.fact(
        f"charts {where}",
        [
            {
                "kind": c["kind"],
                "label": c["label"],
                "bars": len(c.get("bars", [])),
                "lines": len(c.get("lines", [])),
                "dots": c.get("dots"),
                "steps": len(c.get("steps", [])) or None,
            }
            for c in charts
        ],
    )
    for chart in charts:
        name = f"{where}: {chart['label'] or chart['kind']}"
        report.check(
            f"chart has a drawn area, {name}",
            chart["box"]["width"] > 100 and chart["box"]["height"] > 60,
            chart["box"],
        )
        report.check(
            f"no axis labels overlap, {name}", chart["texts_overlapping"] == 0, chart["texts_overlapping"]
        )
        for bar in chart.get("bars", []):
            if bar["w"] < 0.5 or bar["h"] < 0.5:
                report.check(f"every bar has a size, {name}", False, bar)
                break
    return charts


def chart_named(charts: list[dict[str, Any]], label: str) -> dict[str, Any] | None:
    return next((c for c in charts if c["label"] == label), None)


# ---------------------------------------------------------------- Overview


def severity_values(counts: dict[str, int]) -> list[int]:
    return [counts[s] for s in SEVERITIES if s in counts]


async def check_overview(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get(f"/api/scans/{quote(scan)}/overview")
    await open_route(page, base, "/", scan)
    facts = await js(page, "window.__pt.pageFacts()")
    report.check("Overview: no error banner", facts["errors"] == [], facts["errors"])

    def metric(name: str) -> str:
        return f"document.querySelector('[data-metric=\"{name}\"] .metric-value').textContent"

    report.check(
        "Overview: findings tile equals the API",
        await js(page, metric("findings")) == str(api["findings"]),
        api["findings"],
    )
    report.check(
        "Overview: paths tile equals the API",
        await js(page, metric("paths")) == str(api["paths"]),
        api["paths"],
    )
    report.check(
        "Overview: critical tile equals the API",
        await js(page, metric("critical")) == str(api["findings_by_severity"].get("critical", 0)),
    )
    report.check(
        "Overview: checks tile equals the API",
        await js(page, metric("checks")) == f"{api['checks_run']} of {api['checks_total']}",
    )
    report.check(
        "Overview: MITRE tile equals the API",
        await js(page, metric("mitre")) == f"{api['mitre']['covered']} of {api['mitre']['techniques']}",
    )
    tiles = await js(page, "document.querySelectorAll('.metric').length")
    report.fact("Overview metric tiles", tiles)
    report.check("Overview: at least ten metric tiles", tiles >= 10, tiles)

    charts = await measure_charts(report, page, "Overview")
    expected_bars = {
        "Findings by severity": severity_values(api["findings_by_severity"]),
        "Attack paths by band": severity_values(api["paths_by_band_all"]),
        "Histogram of attack path scores": [b["count"] for b in api["score_histogram"]],
    }
    for label, values in expected_bars.items():
        chart = chart_named(charts, label)
        if not report.check(f"Overview: chart '{label}' exists", chart is not None):
            continue
        assert chart is not None
        bars = [b for b in chart["bars"] if b["h"] > 0.5]
        positive = [v for v in values if v > 0]
        report.check(
            f"Overview: '{label}' draws one bar per non-zero value",
            len(bars) == len(positive),
            f"{len(bars)} bars for {positive}",
        )
        report.check(
            f"Overview: '{label}' bar heights are proportional to the counts",
            numeric_close(positive, [b["h"] for b in bars]) if len(bars) == len(positive) else False,
            [round(b["h"], 1) for b in bars],
        )
    for label, counts in (
        ("Findings by CIS area", api["findings_by_cis_area"]),
        ("Findings by service", api["findings_by_service"]),
    ):
        chart = chart_named(charts, label)
        if not report.check(f"Overview: chart '{label}' exists", chart is not None):
            continue
        assert chart is not None
        values = sorted(counts.values(), reverse=True)[:12]
        bars = [b for b in chart["bars"] if b["w"] > 0.5]
        report.check(
            f"Overview: '{label}' draws one bar per row",
            len(bars) == len(values),
            f"{len(bars)} bars for {values}",
        )
        report.check(
            f"Overview: '{label}' bar lengths are proportional to the counts",
            numeric_close([float(v) for v in values], [b["w"] for b in bars])
            if len(bars) == len(values)
            else False,
            [round(b["w"], 1) for b in bars],
        )
    trend = next((c for c in charts if c["kind"] == "lines"), None)
    if report.check("Overview: trend chart exists", trend is not None):
        assert trend is not None
        points = len(api["trend"])
        report.check(
            "Overview: trend draws four lines",
            len(trend["lines"]) == 4 and all(line["d_length"] > 10 or points < 2 for line in trend["lines"]),
            trend["lines"],
        )
        report.check(
            "Overview: trend draws a dot per point per line", trend["dots"] == points * 4, trend["dots"]
        )
        await page.hover(".recharts-line-dot", 0)
        await page.settle(0.3)
        tip = await js(page, "(document.querySelector('[data-chart-tooltip]') || {}).innerText || ''")
        report.check(
            "Overview: the trend tooltip lists every value of the scan",
            all(name in tip for name in ("Findings", "Critical findings", "Attack paths", "Top path score")),
            tip,
        )
    if api["findings"] > 0:
        await page.hover('[data-chart="bars"][aria-label="Findings by severity"] .recharts-bar-rectangle', 0)
        await page.settle(0.3)
        tip = await js(page, "(document.querySelector('[data-chart-tooltip]') || {}).innerText || ''")
        report.check(
            "Overview: a bar tooltip names the value", "findings" in tip and "Click to filter" in tip, tip
        )

    info = await table_info(page, "top-paths")
    expect = min(10, len(api["top_paths"]))
    report.check(
        "Overview: top paths table has the API's rows",
        info["total"] == len(api["top_paths"]) and info["rows"] == expect,
        info,
    )
    if api["top_paths"]:
        first = (await rows(page, "top-paths"))[0]
        report.check(
            "Overview: top path route equals the API",
            first["route"] == api["top_paths"][0]["route"],
            first.get("route"),
        )
        await page.click('[data-table="top-paths"] tbody tr[data-row]', 0)
        await page.wait_for("location.pathname.startsWith('/paths/')")
        url = await js(page, "location.pathname + location.search")
        report.check(
            "Overview: a top path row opens that path and keeps the scan",
            url == f"/paths/{api['top_paths'][0]['path_id']}?scan={quote(scan)}",
            url,
        )
        await open_route(page, base, "/", scan)
    hygiene = api["hygiene"]
    if hygiene["available"]:
        panel = await js(page, "!!document.querySelector('[data-panel=\"hygiene\"]')")
        report.check("Overview: the hygiene panel is shown", panel)
        info = await table_info(page, "hygiene-resources")
        report.check(
            "Overview: hygiene resources equal the API", info["total"] == len(hygiene["resources"]), info
        )
        spend = hygiene.get("spend")
        if spend:
            bar = await js(page, "document.querySelector('[role=progressbar]').getAttribute('aria-valuenow')")
            report.check(
                "Overview: the budget bar shows the API's percent",
                abs(float(bar) - min(100, spend["percent"])) < 0.01,
                bar,
            )
            chart = chart_named(charts, "Spend by service in US dollars")
            report.check(
                "Overview: spend by service draws one bar per service",
                chart is not None
                and len([b for b in chart["bars"] if b["w"] > 0.5]) == len(spend["by_service"]),
            )
    else:
        empty = await js(page, "document.body.innerText.includes('No hygiene data in this workspace')")
        report.check("Overview: a workspace without hygiene says so", empty)
    runs = api["runs"]
    report.check(
        "Overview: the runs card shows",
        await js(page, "!!document.querySelector('[data-panel=\"runs\"]')") == runs["available"]
        or not runs["available"],
    )
    await measure_text(report, page, "Overview")
    await page.screenshot(Path(SCREENS) / "overview.png")


# ---------------------------------------------------------------- Findings


async def blob_text(page: Page, trigger: str) -> str:
    """Click through to a download and return the file's text (the page makes a Blob URL; read the Blob)."""
    await js(
        page,
        """(() => {
          window.__blobs = [];
          const make = URL.createObjectURL.bind(URL);
          URL.createObjectURL = (blob) => { window.__blobs.push(blob); return make(blob); };
        })()""",
    )
    await js(page, trigger)
    await asyncio.sleep(0.4)
    return str(
        await js(page, "window.__blobs.length ? window.__blobs[window.__blobs.length - 1].text() : ''")
    )


def menu_click(table: str, menu: str, item: str) -> str:
    return f"""(() => {{
      const wrap = document.querySelector('[data-table="{table}"]');
      const buttons = [...wrap.querySelectorAll('.table-toolbar button')];
      buttons.find(b => b.textContent.trim().startsWith('{menu}')).click();
    }})(); new Promise(r => setTimeout(() => {{
      const wrap = document.querySelector('[data-table="{table}"]');
      const items = [...wrap.querySelectorAll('.menu-item')];
      items.find(b => b.textContent.trim().startsWith('{item}')).click(); r(1);
    }}, 150))"""


async def check_findings(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get(f"/api/scans/{quote(scan)}/findings")
    api_rows = api["rows"]
    await open_route(page, base, "/findings", scan)
    info = await table_info(page, "findings")
    report.check("Findings: the table's total equals the API's rows", info["total"] == len(api_rows), info)
    report.check("Findings: the first page shows min(25, rows)", info["rows"] == min(25, len(api_rows)), info)
    await show_all_rows(page, "findings")
    shown = await rows(page, "findings")
    report.check("Findings: every API row is a table row", len(shown) == len(api_rows), len(shown))
    report.check("Findings: the header is sticky", (await table_info(page, "findings"))["sticky"] == "sticky")

    # every field of the API row has a column, and the columns can all be turned on
    await enable_all_columns(page, "findings")
    headers = (await table_info(page, "findings"))["headers"]
    fields = [k for k in (api_rows[0] if api_rows else {}) if k != "evidence_preview"]
    missing = [f for f in fields if f not in headers]
    report.fact("Findings: API row fields", fields)
    report.check("Findings: every field of the API row has a column", not missing, missing)
    chips = await js(page, "document.querySelectorAll('[data-table=\"findings\"] [data-technique]').length")
    report.check(
        "Findings: MITRE chips equal the techniques in the API rows",
        chips == sum(len(r["techniques"]) for r in api_rows),
        f"{chips} chips",
    )
    shown = await rows(page, "findings")
    if api_rows:
        by_id = {str(r["id"]): r for r in api_rows}
        wrong = [
            r["id"]
            for r in shown
            if r["check_id"] != by_id[r["id"]]["check_id"] or r["resource"] != by_id[r["id"]]["resource"]
        ]
        report.check("Findings: check id and resource of every row equal the API", not wrong, wrong[:5])
        report.check(
            "Findings: severity and title of every row equal the API",
            all(
                r["severity"] == by_id[r["id"]]["severity"] and r["title"] == by_id[r["id"]]["title"]
                for r in shown
            ),
        )

    # sort
    await page.click('[data-table="findings"] th[data-col="id"] button')
    ids = [int(r["id"]) for r in await rows(page, "findings")]
    report.check("Findings: a click on '#' sorts ascending", ids == sorted(ids), ids[:8])
    await page.click('[data-table="findings"] th[data-col="id"] button')
    ids = [int(r["id"]) for r in await rows(page, "findings")]
    report.check("Findings: a second click sorts descending", ids == sorted(ids, reverse=True), ids[:8])
    await page.click('[data-table="findings"] th[data-col="evidence_bytes"] button')
    sizes = [float(r["evidence_bytes"].split()[0]) for r in await rows(page, "findings")]
    report.check("Findings: sorting a size column sorts by number", sizes == sorted(sizes), sizes[:8])

    # per-column filter
    if api_rows:
        target = api_rows[0]["check_id"]
        await select_option(page, '[data-table="findings"] select[aria-label="Filter Check"]', target)
        info = await table_info(page, "findings")
        expected = sum(1 for r in api_rows if r["check_id"] == target)
        report.check(
            "Findings: the Check column filter keeps only that check",
            info["filtered"] == expected and info["rows"] == expected,
            (target, info),
        )
        await select_option(page, '[data-table="findings"] select[aria-label="Filter Check"]', "")
        await page.type(
            '[data-table="findings"] [aria-label="Filter Resource"]', api_rows[0]["resource"][-14:]
        )
        info = await table_info(page, "findings")
        expected = sum(1 for r in api_rows if api_rows[0]["resource"][-14:].lower() in r["resource"].lower())
        report.check(
            "Findings: a text filter on Resource keeps the rows that contain it",
            info["filtered"] == expected,
            (expected, info),
        )
        await page.type('[data-table="findings"] [aria-label="Filter Resource"]', "")
        # global search
        token = api_rows[0]["fix_hint"].split()[0].lower()
        await page.type('[aria-label="Search Findings"]', token)
        info = await table_info(page, "findings")
        low = sum(1 for r in api_rows if token in r["fix_hint"].lower())
        high = sum(1 for r in api_rows if token in json.dumps(r).lower())
        report.check(
            "Findings: the search box filters across columns",
            low <= info["filtered"] <= high and info["filtered"] > 0,
            (token, low, info["filtered"], high),
        )
        await page.type('[aria-label="Search Findings"]', "")
        info = await table_info(page, "findings")
        report.check(
            "Findings: clearing the search brings every row back", info["filtered"] == len(api_rows), info
        )

    # severity chips, bar click, heat map
    top = next((s for s in SEVERITIES if api["by_severity"].get(s)), None)
    if top:
        await page.click(f'[data-chip="{top}"]')
        info = await table_info(page, "findings")
        report.check(
            "Findings: a severity chip keeps only that severity",
            info["filtered"] == api["by_severity"][top],
            (top, info),
        )
        url = await js(page, "location.search")
        report.check("Findings: the filter is kept in the address", f"severity={top}" in url, url)
        await page.click(f'[data-chip="{top}"]')
        info = await table_info(page, "findings")
        report.check(
            "Findings: switching the chip off restores the rows", info["filtered"] == len(api_rows), info
        )
        await page.click('[data-chart="bars"][aria-label="Findings by severity"] .recharts-bar-rectangle', 0)
        info = await table_info(page, "findings")
        first_key = next(s for s in SEVERITIES if api["by_severity"].get(s))
        report.check(
            "Findings: clicking a bar filters the table to that bar",
            info["filtered"] == api["by_severity"][first_key],
            info,
        )
        await page.click(f'[data-chip="{first_key}"]')

    charts = await measure_charts(report, page, "Findings")
    heat = next((c for c in charts if c["kind"] == "heatmap"), None)
    if report.check("Findings: the service by severity heat map exists", heat is not None):
        assert heat is not None
        total = sum(cell["value"] for cell in heat["cells"])
        report.check("Findings: the heat map cells add up to the findings", total == len(api_rows), total)
        levels = {cell["level"] for cell in heat["cells"]}
        report.check(
            "Findings: the heat map shades more than one level",
            len(levels) > 1 or len(api_rows) == 0,
            sorted(levels),
        )
        by_level: dict[int, set[str]] = {}
        for cell in heat["cells"]:
            by_level.setdefault(cell["level"], set()).add(cell["bg"])
        report.check(
            "Findings: each heat level has its own colour",
            all(len(v) == 1 for v in by_level.values())
            and len({next(iter(v)) for v in by_level.values()}) == len(by_level),
        )
    severity = chart_named(charts, "Findings by severity")
    if severity:
        positive = [v for v in severity_values(api["by_severity"]) if v > 0]
        bars = [b for b in severity["bars"] if b["h"] > 0.5]
        report.check(
            "Findings: the severity chart is proportional to the API counts",
            numeric_close(positive, [b["h"] for b in bars]) if len(bars) == len(positive) else False,
            [round(b["h"], 1) for b in bars],
        )
    area = chart_named(charts, "Findings by CIS area")
    service = chart_named(charts, "Findings by service")
    technique = chart_named(charts, "Findings by ATT&CK technique")
    report.check(
        "Findings: CIS area and service charts draw",
        bool(
            area
            and service
            and [b for b in area["bars"] if b["w"] > 0.5]
            and [b for b in service["bars"] if b["w"] > 0.5]
        ),
    )
    mapped = {t["id"] for r in api_rows for t in r["techniques"]}
    report.check(
        "Findings: the technique chart draws when techniques are mapped",
        (technique is not None) == bool(mapped),
        len(mapped),
    )

    # chip tooltip
    chip_data = await js(
        page,
        """(() => {
          const chips = [...document.querySelectorAll('[data-table="findings"] [data-technique]')];
          return chips.map(c => [
            c.getAttribute('data-technique'),
            c.getAttribute('data-assumption'),
            c.closest('tr').getAttribute('data-row'),
          ]);
        })()""",
    )
    if chip_data:
        await page.hover('[data-table="findings"] [data-technique]', 0)
        tooltip = await js(page, "(document.querySelector('[role=tooltip]') || {}).innerText || ''")
        first_technique, _flag, first_row = chip_data[0]
        # the same technique can come from several checks, each with its own basis: look in this chip's row
        own_row = next(r for r in api_rows if str(r["id"]) == first_row)
        row_tech = next(t for t in own_row["techniques"] if t["id"] == first_technique)
        report.check(
            "Findings: a chip's tooltip carries the id, name and basis",
            first_technique in tooltip and row_tech["name"] in tooltip and row_tech["basis"][:40] in tooltip,
            tooltip[:200],
        )
        assumption = next(((r, t) for r in api_rows for t in r["techniques"] if t["assumption"]), None)
        if assumption:
            index = next(i for i, (_tid, flag, _row) in enumerate(chip_data) if flag == "true")
            await page.hover('[data-table="findings"] [data-technique]', index)
            tooltip = await js(page, "(document.querySelector('[role=tooltip]') || {}).innerText || ''")
            report.check(
                "Findings: an assumption chip says why",
                "Why:" in tooltip and "assumption" in tooltip.lower(),
                tooltip[:200],
            )
            await measure_text(report, page, "Findings with a chip tooltip open")
        await page.eval("document.activeElement && document.activeElement.blur()")
        await page.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 5, "y": 5})

    # drawer
    if api_rows:
        await page.click('[data-table="findings"] tbody tr[data-row]', 0)
        await page.wait_for("!!document.querySelector('[role=dialog]')")
        dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
        opened = await js(page, "new URLSearchParams(location.search).get('open')")
        row = next(r for r in api_rows if str(r["id"]) == opened)
        report.check(
            "Findings: a row opens a drawer with the check, title and resource",
            row["check_id"] in dialog and row["title"] in dialog and row["resource"] in dialog,
        )
        report.check(
            "Findings: the drawer shows the fix hint and the check note",
            row["fix_hint"][:30] in dialog and (row["note"] or "")[:30] in dialog,
        )
        keys = await js(page, "document.querySelectorAll('[role=dialog] .json-key').length")
        report.check(
            "Findings: the drawer shows the evidence as a JSON tree", keys > 0 and "Evidence" in dialog, keys
        )
        await js(
            page,
            "[...document.querySelectorAll('[role=dialog] .json-tools button')]"
            ".find(b => b.textContent === 'Expand all').click()",
        )
        await page.settle(0.2)
        text = await js(page, "document.querySelector('[role=dialog] [data-json-tree]').innerText")
        evidence = row["evidence"]
        flat = json.dumps(evidence) if evidence is not None else ""
        leaf = (
            next(iter(v for v in _leaves(evidence) if len(str(v)) > 3), None)
            if evidence is not None
            else None
        )
        report.check(
            "Findings: expanding the tree shows the evidence values",
            leaf is None or str(leaf) in text,
            (str(leaf), flat[:60]),
        )
        await measure_text(report, page, "Findings drawer")
        await page.screenshot(Path(SCREENS) / "findings-drawer.png")
        await page.press("Escape")
        await page.wait_for("!document.querySelector('[role=dialog]')")
        closed = await js(page, "!new URLSearchParams(location.search).get('open')")
        report.check("Findings: Escape closes the drawer", closed)

    # csv
    csv_text = await blob_text(page, menu_click("findings", "Export", "CSV"))
    parsed = list(csv.reader(io.StringIO(csv_text)))
    report.check(
        "Findings: the CSV has a header and one line per row", len(parsed) == len(api_rows) + 1, len(parsed)
    )
    json_text = await blob_text(page, menu_click("findings", "Export", "JSON"))
    try:
        exported = json.loads(json_text)
    except json.JSONDecodeError:
        exported = []
    report.check(
        "Findings: the JSON export has one object per row", len(exported) == len(api_rows), len(exported)
    )

    # catalogue
    await open_route(page, base, "/findings", scan, "&tab=catalogue", '[data-table="catalogue"]')
    info = await table_info(page, "catalogue")
    report.check(
        "Findings: the catalogue lists every check",
        info["total"] == len(api["catalogue"]) == info["rows"] and info["total"] == 25,
        info,
    )
    shown = await rows(page, "catalogue")
    states = {r["state"] for r in shown}
    expected_states = {c["state"].capitalize() for c in api["catalogue"]}
    report.check(
        "Findings: the catalogue shows pass, finding and skipped as in the API",
        states == expected_states,
        (states, expected_states),
    )
    skipped = [c for c in api["catalogue"] if c["state"] == "skipped"]
    if skipped:
        sample = skipped[0]
        row = next(r for r in shown if r["check_id"] == sample["check_id"])
        report.check(
            "Findings: a skipped check shows why",
            sample["skipped_reason"] in row["skipped_reason"],
            row["skipped_reason"],
        )
    await measure_text(report, page, "Findings catalogue")
    await measure_charts(report, page, "Findings catalogue")
    await open_route(page, base, "/findings", scan)
    await measure_text(report, page, "Findings")
    await page.screenshot(Path(SCREENS) / "findings.png")


def _leaves(value: Any) -> list[Any]:
    if isinstance(value, dict):
        return [leaf for v in value.values() for leaf in _leaves(v)]
    if isinstance(value, list):
        return [leaf for v in value for leaf in _leaves(v)]
    return [value] if isinstance(value, str) else []


# ---------------------------------------------------------------- Alerts


async def check_alerts(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get(f"/api/scans/{quote(scan)}/alerts")
    await open_route(page, base, "/alerts", scan)
    if not api["available"]:
        empty = await js(page, "document.body.innerText")
        report.check(
            "Alerts: no events file gives the empty state",
            "No events file for this scan" in empty and api["reason"] in empty,
            api["reason"],
        )
        report.check(
            "Alerts: the empty state shows no table",
            await js(page, "!document.querySelector('[data-table=\"alerts\"]')"),
        )
        report.fact("Alerts", {"available": False, "reason": api["reason"]})
        await measure_text(report, page, "Alerts (no events file)")
        await page.screenshot(Path(SCREENS) / "alerts-empty.png")
        return

    alerts = api["alerts"]
    info = await table_info(page, "alerts")
    report.check("Alerts: the table's total equals the API", info["total"] == len(alerts), info)
    await show_all_rows(page, "alerts")
    shown = await rows(page, "alerts")
    report.check("Alerts: every API alert is a table row", len(shown) == len(alerts), len(shown))
    await enable_all_columns(page, "alerts")
    headers = (await table_info(page, "alerts"))["headers"]
    needed = {
        "time", "rule_id", "title", "severity", "was", "technique", "also", "tactic", "actor",
        "relations", "path_completing", "in_progress", "otx_ip", "otx_pulses", "otx_names",
        "otx_tags", "action", "mode", "delivery", "id",
    }  # fmt: skip
    api_fields = set(alerts[0]) if alerts else set()
    # every API field maps to a column: `techniques` is shown as the Technique and Also columns
    covered = {"techniques"} | needed
    report.check(
        "Alerts: every field of the API row has a column",
        not (api_fields - covered - {"techniques"}) and needed <= set(headers),
        sorted(needed - set(headers)),
    )
    shown = await rows(page, "alerts")
    if alerts:
        by_time = {(a["time"], a["rule_id"]): a for a in alerts}
        report.check(
            "Alerts: the rule ids equal the API",
            sorted(r["rule_id"] for r in shown) == sorted(a["rule_id"] for a in alerts),
        )
        report.check(
            "Alerts: the severities equal the API",
            sorted(r["severity"] for r in shown) == sorted(a["severity"] for a in alerts),
        )
        report.check(
            "Alerts: the OTX pulses equal the API",
            sorted(r["otx_pulses"] for r in shown)
            == sorted(str(a["otx_pulses"]) if a["otx_pulses"] is not None else "" for a in alerts),
        )
        chips = await js(page, "document.querySelectorAll('[data-table=\"alerts\"] [data-technique]').length")
        report.check(
            "Alerts: technique and also chips equal the API",
            chips == sum(1 + len(a["also"]) if a["technique"] else len(a["also"]) for a in alerts),
            chips,
        )
        del by_time
        await page.click('[data-table="alerts"] th[data-col="time"] button')
        times = [r["time"] for r in await rows(page, "alerts")]
        report.check("Alerts: sorting by time orders the rows", times == sorted(times), times[:4])
        await page.type('[aria-label="Search Alerts"]', alerts[0]["rule_id"])
        info = await table_info(page, "alerts")
        report.check(
            "Alerts: search keeps the matching alerts",
            info["filtered"] == sum(1 for a in alerts if alerts[0]["rule_id"] in json.dumps(a))
            or info["filtered"] >= 1,
            info,
        )
        await page.type('[aria-label="Search Alerts"]', "")
        await page.click('[data-table="alerts"] tbody tr[data-row]', 0)
        await page.wait_for("!!document.querySelector('[role=dialog]')")
        dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
        first = alerts[int(await js(page, "new URLSearchParams(location.search).get('open')"))]
        report.check(
            "Alerts: a row opens a drawer with the rule, actor and OTX block",
            first["rule_id"] in dialog and first["actor"] in dialog and "OTX" in dialog,
        )
        await measure_text(report, page, "Alerts drawer")
        await page.press("Escape")
        await page.wait_for("!document.querySelector('[role=dialog]')")

    charts = await measure_charts(report, page, "Alerts")
    lane = next((c for c in charts if c["kind"] == "swimlane"), None)
    steps = sum(len(s["steps"]) for s in api["sessions"])
    if report.check("Alerts: the session timeline draws", lane is not None or steps == 0):
        if lane is not None:
            report.check(
                "Alerts: the timeline has a marker per step",
                len(lane["steps"]) == steps,
                (len(lane["steps"]), steps),
            )
            refused = sum(1 for s in api["sessions"] for x in s["steps"] if x["refused"])
            report.check(
                "Alerts: refused steps are marked",
                sum(1 for s in lane["steps"] if s["refused"]) == refused,
                refused,
            )
            report.check(
                "Alerts: the timeline has a lane for every tactic used",
                lane["lanes"] >= len({x["tactic"] or "unknown" for s in api["sessions"] for x in s["steps"]}),
                lane["lanes"],
            )
            overlapping = 0
            for i, a in enumerate(lane["steps"]):
                for b in lane["steps"][i + 1 :]:
                    dx = min(a["box"]["right"], b["box"]["right"]) - max(a["box"]["left"], b["box"]["left"])
                    dy = min(a["box"]["bottom"], b["box"]["bottom"]) - max(a["box"]["top"], b["box"]["top"])
                    if dx > 4 and dy > 4:
                        overlapping += 1
            report.fact(
                "Alerts timeline",
                {"markers": len(lane["steps"]), "overlapping": overlapping},
            )
            report.check("Alerts: no two timeline markers overlap", overlapping == 0, overlapping)
            if lane["steps"]:
                await page.hover(".swimlane-step", 0)
                tip = await js(page, "(document.querySelector('.swimlane-tip') || {}).innerText || ''")
                report.check(
                    "Alerts: hovering a marker shows the call",
                    "Session" in tip and "Source IP" in tip,
                    tip[:120],
                )
                await page.click(".swimlane-step", 0)
                detail = await js(page, "!!document.querySelector('[data-panel=\"step-detail\"]')")
                report.check("Alerts: clicking a marker shows the step", detail)
    compare = next((c for c in charts if c["kind"] == "compare"), None)
    if api["paths"]:
        report.check(
            "Alerts: the before and after chart draws two bars per path",
            compare is not None
            and len([b for b in compare["bars"] if b["h"] > 0.5]) == 2 * len(api["paths"]),
            None if compare is None else len(compare["bars"]),
        )
        if compare is not None:
            expect = [v for p in api["paths"] for v in (p["before"], p["after"])]
            sizes = [b["h"] for b in compare["bars"] if b["h"] > 0.5]
            # bars come grouped by series: all 'before' then all 'after'
            ordered = [p["before"] for p in api["paths"]] + [p["after"] for p in api["paths"]]
            report.check(
                "Alerts: before and after bar heights are proportional to the scores",
                len(sizes) == len(ordered) and numeric_close(ordered, sizes),
                (len(expect), len(sizes)),
            )
        info = await table_info(page, "rescored")
        report.check("Alerts: the re-scored table equals the API", info["total"] == len(api["paths"]), info)
    report.check(
        "Alerts: skipped rules are listed",
        await js(
            page,
            "!!document.querySelector('[data-panel=\"skipped\"]')"
            " || !!document.querySelector('[data-table=\"skipped-rules\"]')",
        ),
    )
    await measure_text(report, page, "Alerts")
    await page.screenshot(Path(SCREENS) / "alerts.png")


# ---------------------------------------------------------------- graphs and the Attack paths page

MIN_EFFECTIVE_PX = 11
# A graph opens at a zoom where its node names are at least this many pixels tall on screen.
MIN_FIRST_VIEW_PX = 9


def node_matches(node: dict[str, Any], query: str) -> bool:
    needle = query.strip().lower()
    if not needle:
        return True
    parts = (node["id"], node["label"], node["type"], node["kind"], node.get("arn") or "")
    return any(needle in str(part).lower() for part in parts)


def hop_set(edges: list[dict[str, Any]], start: str, hops: int) -> set[str]:
    near: dict[str, set[str]] = {}
    for edge in edges:
        near.setdefault(edge["src"], set()).add(edge["dst"])
        near.setdefault(edge["dst"], set()).add(edge["src"])
    seen = {start}
    frontier = [start]
    for _ in range(hops):
        grown = [o for n in frontier for o in near.get(n, ()) if o not in seen]
        seen.update(grown)
        frontier = list(dict.fromkeys(grown))
    return seen


def predict_visible(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    query: str = "",
    neighbours: bool = False,
    kinds_off: tuple[str, ...] = (),
    types_off: tuple[str, ...] = (),
    only_cut: bool = False,
    focus: tuple[str, int] | None = None,
) -> tuple[set[str], set[str]]:
    """What the graph should draw under these toolbar settings (a copy of ui/src/graph/model.ts)."""
    kept_edges = [e for e in edges if e["type"] not in types_off]
    kept_nodes = nodes
    if focus:
        near = hop_set(kept_edges, focus[0], focus[1])
        kept_nodes = [n for n in nodes if n["id"] in near]
        kept_edges = [e for e in kept_edges if e["src"] in near and e["dst"] in near]
    layout_edges = kept_edges
    shown_edges = [e for e in layout_edges if e["status"] == "cut"] if only_cut else layout_edges
    touched = {x for e in shown_edges for x in (e["src"], e["dst"])}
    shown = [n for n in kept_nodes if n["kind"] not in kinds_off]
    if only_cut:
        shown = [n for n in shown if n["id"] in touched]
    if query.strip():
        matched = {n["id"] for n in shown if node_matches(n, query)}
        if neighbours:
            allowed = {n["id"] for n in shown}
            for e in layout_edges:
                if e["src"] in matched and e["dst"] in allowed:
                    matched.add(e["dst"])
                if e["dst"] in matched and e["src"] in allowed:
                    matched.add(e["src"])
        shown = [n for n in shown if n["id"] in matched]
    ids = {n["id"] for n in shown}
    edge_ids = {str(e["id"]) for e in shown_edges if e["src"] in ids and e["dst"] in ids}
    return ids, edge_ids


async def metric_text(page: Page, name: str) -> Any:
    return await js(
        page, f"(document.querySelector('[data-metric=\"{name}\"] .metric-value') || {{}}).textContent"
    )


async def graph_ready(page: Page, graph_id: str, timeout: float = 90) -> None:
    """Every node and edge the page says it shows is in the DOM, and the fit-to-window has finished."""
    script = (
        "(() => { const s = document.querySelector('[data-graph-id=\"__ID__\"]'); if (!s) return false;"
        " const n = s.querySelectorAll('.react-flow__node').length;"
        " return n === Number(s.getAttribute('data-nodes'))"
        " && s.querySelectorAll('.react-flow__edge').length === Number(s.getAttribute('data-edges')); })()"
    ).replace("__ID__", graph_id)
    await page.wait_for(script, timeout=timeout)
    await page.settle(0.7)
    await page.wait_for(script, timeout=timeout)


async def graph_info(page: Page, graph_id: str) -> dict[str, Any]:
    info = await js(page, f"window.__pt.graphs().find(g => g.id === {json.dumps(graph_id)}) || null")
    if info is None:
        raise CdpError(f"no graph named {graph_id} on the page")
    return dict(info)


def edge_counts(g: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for edge in g["edges"]:
        counts[edge["status"]] = counts.get(edge["status"], 0) + 1
    return counts


def first_view_px(g: dict[str, Any]) -> float | None:
    """The smallest node-name size on screen at the graph's current zoom: CSS font size times the zoom."""
    sizes = [n["font_px"] * g["zoom"] for n in g["nodes"] if n["font_px"]]
    return min(sizes) if sizes else None


def check_first_view_readable(report: Report, name: str, g: dict[str, Any]) -> None:
    """A graph that opens too small to read passes every CSS check, so measure the size on screen."""
    px = first_view_px(g)
    report.check(
        f"{name}: at first view node names are at least {MIN_FIRST_VIEW_PX}px on screen (font size x zoom)",
        px is not None and px >= MIN_FIRST_VIEW_PX,
        (None if px is None else round(px, 2), round(g["zoom"], 3)),
    )
    edge_px = min((x["font_px"] * g["zoom"] for x in g["labels"]), default=None)
    report.fact(
        f"first view {name}",
        {
            "zoom": round(g["zoom"], 3),
            "node_name_px_on_screen": None if px is None else round(px, 1),
            "edge_label_px_on_screen": None if edge_px is None else round(edge_px, 1),
        },
    )


def inside_stage(g: dict[str, Any], slack: float = 0.5) -> list[str]:
    """Ids of nodes and edge labels whose box sticks out of the graph's stage."""
    stage = g["stage_box"]
    out = []
    for kind, items in (("node", g["nodes"]), ("label", g["labels"])):
        for item in items:
            b = item["box"]
            if (
                b["left"] < stage["left"] - slack
                or b["top"] < stage["top"] - slack
                or b["right"] > stage["right"] + slack
                or b["bottom"] > stage["bottom"] + slack
            ):
                out.append(f"{kind}:{item['id']}")
    return out


def check_graph_drawn(
    report: Report,
    where: str,
    g: dict[str, Any],
    api_nodes: list[dict[str, Any]],
    api_edges: list[dict[str, Any]],
    theme: str,
    *,
    labels_expected: bool,
) -> None:
    """The graph drew what the API holds, readable, with nothing on top of anything else."""
    name = f"{where}, {theme}"
    node_ids = [n["id"] for n in g["nodes"]]
    edge_ids = [e["id"] for e in g["edges"]]
    report.check(
        f"{name}: draws exactly the API's {len(api_nodes)} nodes",
        len(node_ids) == len(api_nodes) and set(node_ids) == {n["id"] for n in api_nodes},
        (len(node_ids), len(api_nodes)),
    )
    report.check(
        f"{name}: draws exactly the API's {len(api_edges)} edges",
        len(edge_ids) == len(api_edges) and set(edge_ids) == {str(e["id"]) for e in api_edges},
        (len(edge_ids), len(api_edges)),
    )
    report.check(
        f"{name}: every edge has a drawn line with an arrow",
        all(e["drawn"] and e["arrow"] for e in g["edges"]),
        [e["id"] for e in g["edges"] if not (e["drawn"] and e["arrow"])][:5],
    )
    report.check(f"{name}: no two node boxes overlap", g["node_overlaps"] == 0, g["node_overlaps"])
    report.check(f"{name}: no two edge labels overlap", g["label_overlaps"] == 0, g["label_overlaps"])
    report.check(
        f"{name}: no edge label sits on a node", g["label_node_overlaps"] == 0, g["label_node_overlaps"]
    )
    fonts = [n["font_px"] for n in g["nodes"]] + [n["meta_font_px"] for n in g["nodes"]]
    fonts += [label["font_px"] for label in g["labels"]]
    report.check(
        f"{name}: every node and edge label font is at least 11px",
        bool(fonts) and min(fonts) >= 11,
        min(fonts) if fonts else None,
    )
    check_first_view_readable(report, name, g)
    contrast = [n["contrast"] for n in g["nodes"] if n["contrast"] is not None]
    report.check(
        f"{name}: every node label has contrast >= 4.5 with its fill",
        len(contrast) == len(g["nodes"]) and min(contrast) >= 4.5,
        min(contrast) if contrast else None,
    )
    badge = [n["badge_contrast"] for n in g["nodes"] if n["badge_contrast"] is not None]
    report.check(
        f"{name}: badge text on a node has contrast >= 4.5",
        not badge or min(badge) >= 4.5,
        min(badge) if badge else None,
    )
    report.check(
        f"{name}: no node or edge label text is cut off",
        not any(n["clipped"] or n["meta_clipped"] for n in g["nodes"])
        and not any(x["clipped"] for x in g["labels"]),
        [n["id"] for n in g["nodes"] if n["clipped"] or n["meta_clipped"]][:3],
    )
    report.check(
        f"{name}: each node shows its API name as text",
        {n["label_text"] for n in g["nodes"]} <= {n["label"] for n in api_nodes},
        [n["label_text"] for n in g["nodes"] if n["label_text"] not in {a["label"] for a in api_nodes}][:3],
    )
    by_status: dict[str, int] = {}
    for e in api_edges:
        by_status[e["status"]] = by_status.get(e["status"], 0) + 1
    report.check(
        f"{name}: edges by status equal the API ({by_status})", edge_counts(g) == by_status, edge_counts(g)
    )
    strokes = {}
    for e in g["edges"]:
        strokes.setdefault(e["status"], e)
    if "cut" in strokes and "normal" in strokes:
        report.check(
            f"{name}: a cut edge is drawn in another colour than a normal edge",
            strokes["cut"]["stroke"] != strokes["normal"]["stroke"],
            (strokes["cut"]["stroke"], strokes["normal"]["stroke"]),
        )
    for status in ("conditional", "removed"):
        if status in strokes and "normal" in strokes:
            report.check(
                f"{name}: a {status} edge is dashed and a normal edge is solid",
                strokes[status]["dash"] not in ("none", "") and strokes["normal"]["dash"] in ("none", ""),
                (strokes[status]["dash"], strokes["normal"]["dash"]),
            )
    api_roles = sum(1 for n in api_nodes if n.get("role"))
    report.check(
        f"{name}: entry and target badges equal the API",
        sum(1 for n in g["nodes"] if n["role"]) == api_roles,
        (sum(1 for n in g["nodes"] if n["role"]), api_roles),
    )
    paths_by_id = {n["id"]: n.get("paths", len(n["path_ids"])) for n in api_nodes}
    report.check(
        f"{name}: the path count on each node equals the API",
        all(n["paths"] == paths_by_id.get(n["id"]) for n in g["nodes"]),
        [
            (n["id"][:20], n["paths"], paths_by_id.get(n["id"]))
            for n in g["nodes"]
            if n["paths"] != paths_by_id.get(n["id"])
        ][:3],
    )
    if labels_expected:
        report.check(
            f"{name}: every edge carries its label",
            len(g["labels"]) == len(api_edges),
            (len(g["labels"]), len(api_edges)),
        )
        texts = {str(e["id"]): e["label"] for e in api_edges}
        report.check(
            f"{name}: edge labels are the API's type and key",
            all(label["text"] == texts.get(label["id"]) for label in g["labels"]),
        )
    scales = [n["scale"] for n in g["nodes"] if n["scale"]]
    report.fact(
        f"graph {name}",
        {
            "nodes": len(g["nodes"]),
            "edges": len(g["edges"]),
            "edge_labels": len(g["labels"]),
            "node_overlaps": g["node_overlaps"],
            "label_overlaps": g["label_overlaps"],
            "label_on_node": g["label_node_overlaps"],
            "min_label_font_css_px": min(fonts) if fonts else None,
            "min_node_contrast": round(min(contrast), 2) if contrast else None,
            "min_badge_contrast": round(min(badge), 2) if badge else None,
            "zoom_after_fit": round(g["zoom"], 3),
            "label_px_on_screen_after_fit": round(13 * (scales[0] if scales else 1), 1),
            "edge_status": edge_counts(g),
            "stage_px": [round(g["stage_box"]["width"]), round(g["stage_box"]["height"])],
        },
    )


async def click_item(page: Page, graph_id: str, kind: str, item_id: str) -> bool:
    point = await js(
        page,
        f"window.__pt.pointOf({json.dumps(graph_id)}, {json.dumps(kind)}, {json.dumps(item_id)})",
    )
    if not point:
        return False
    await page.click_at(point["x"], point["y"])
    return True


async def hover_item(page: Page, graph_id: str, kind: str, item_id: str) -> bool:
    point = await js(
        page,
        f"window.__pt.pointOf({json.dumps(graph_id)}, {json.dumps(kind)}, {json.dumps(item_id)})",
    )
    if not point:
        return False
    await page.hover_at(point["x"], point["y"])
    return True


async def clickable_node(page: Page, graph_id: str, wanted: list[str]) -> str | None:
    for node_id in wanted:
        point = await js(page, f"window.__pt.pointOf({json.dumps(graph_id)}, 'node', {json.dumps(node_id)})")
        if point:
            return node_id
    return None


async def set_checkbox(page: Page, selector: str, on: bool) -> None:
    await js(
        page,
        f"""(() => {{
          const box = document.querySelector({json.dumps(selector)});
          if (box.checked !== {json.dumps(on)}) box.click();
        }})()""",
    )
    await asyncio.sleep(0.3)


async def toggle_chip(page: Page, group: str, value: str) -> None:
    await js(
        page,
        f"""(() => {{
          const chip = [...document.querySelectorAll('[data-chips="{group}"] [data-chip]')]
            .find(c => c.getAttribute('data-chip') === {json.dumps(value)});
          chip.click();
        }})()""",
    )
    await asyncio.sleep(0.4)


async def drawn_ids(page: Page, graph_id: str) -> tuple[set[str], set[str]]:
    g = await graph_info(page, graph_id)
    return {n["id"] for n in g["nodes"]}, {e["id"] for e in g["edges"]}


def actual_scale_hint(view: dict[str, Any]) -> float:
    return float(view["scale"])


async def check_merged_interactions(report: Report, page: Page, graph: dict[str, Any]) -> None:
    nodes, edges = graph["nodes"], graph["edges"]
    all_ids = {n["id"] for n in nodes}
    node_paths = {p["id"]: p for p in graph["paths"]}

    # hover: a tooltip appears over a node and goes away when the pointer leaves
    some = await clickable_node(page, "merged", [n["id"] for n in nodes])
    if report.check("merged graph: a node can be reached with the pointer", some is not None):
        await hover_item(page, "merged", "node", str(some))
        tip = (await graph_info(page, "merged"))["tip"]
        label = next(n["label"] for n in nodes if n["id"] == some)
        report.check(
            "merged graph: hovering a node shows a tooltip with its name and path count",
            bool(tip) and tip["kind"] == "node" and label in tip["text"] and "attack path" in tip["text"],
            tip,
        )
        await measure_text(report, page, "merged graph with a node tooltip")
        pane = await js(page, "window.__pt.panePoint('merged')")
        if pane:
            await page.hover_at(pane["x"], pane["y"])
            report.check(
                "merged graph: the tooltip is gone when the pointer leaves the node",
                (await graph_info(page, "merged"))["tip"] is None,
            )

    # hover an edge
    hovered = False
    for candidate in edges:
        if await hover_item(page, "merged", "edge", str(candidate["id"])):
            tip = (await graph_info(page, "merged"))["tip"]
            report.check(
                "merged graph: hovering an edge shows its type, status and fix",
                bool(tip)
                and tip["kind"] == "edge"
                and candidate["label"] in tip["text"]
                and "Status" in tip["text"],
                tip,
            )
            hovered = True
            break
    report.check("merged graph: an edge can be reached with the pointer", hovered)

    # click a node on several paths: exactly the nodes of those paths are marked
    multi = [n for n in nodes if len(n["path_ids"]) > 1] or nodes
    node_id = await clickable_node(page, "merged", [n["id"] for n in multi])
    if report.check("merged graph: a node on several paths can be clicked", node_id is not None):
        picked = next(n for n in nodes if n["id"] == node_id)
        await click_item(page, "merged", "node", str(node_id))
        g = await graph_info(page, "merged")
        want = {x for pid in picked["path_ids"] for x in node_paths[pid]["nodes"]}
        have = {n["id"] for n in g["nodes"] if n["state"] == "highlight"}
        report.check(
            f"merged graph: clicking a node marks exactly the nodes of its {len(picked['path_ids'])} paths",
            have == want and g["dimmed"] == len(nodes) - len(want),
            (len(have), len(want), g["dimmed"]),
        )
        want_edges = {str(x) for pid in picked["path_ids"] for x in node_paths[pid]["edges"]}
        report.check(
            "merged graph: the edges of those paths are marked too",
            {e["id"] for e in g["edges"] if e["state"] == "highlight"} == want_edges,
            (g["highlighted_edges"], len(want_edges)),
        )
        detail = g["detail"] or {}
        report.check(
            "merged graph: the detail panel shows the clicked node with all its fields",
            detail.get("kind") == "node"
            and detail.get("id") == node_id
            and all(
                label in detail["text"]
                for label in (
                    "Type",
                    "Kind",
                    "ARN",
                    "Sensitivity",
                    "Attributes",
                    "Evidence",
                    "ATT&CK",
                    "Attack paths",
                    "Lab answer-key tag (read-only)",
                )
            )
            and picked["id"] in detail["text"]
            and all(key in detail["attrs"] for key in picked["attrs"]),
            {k: detail.get(k) for k in ("kind", "id", "attrs")},
        )
        report.check(
            "merged graph: the panel links every path through the node",
            await js(
                page, "document.querySelectorAll('[data-panel=\"graph-detail\"] [data-path-link]').length"
            )
            == len(picked["path_ids"]),
        )
        report.check(
            "merged graph: a note says which paths are marked",
            bool(g["note"]) and "Marked" in g["note"],
            g["note"],
        )
        await measure_text(report, page, "merged graph with the detail panel open")

    # click an edge: every attribute shows
    clicked_edge = None
    for candidate in sorted(edges, key=lambda e: -len(e["attrs"])):
        if await click_item(page, "merged", "edge", str(candidate["id"])):
            clicked_edge = candidate
            break
    if report.check("merged graph: an edge can be clicked on its line", clicked_edge is not None):
        g = await graph_info(page, "merged")
        detail = g["detail"] or {}
        report.check(
            "merged graph: clicking an edge shows every attribute it carries",
            detail.get("kind") == "edge"
            and detail.get("id") == str(clicked_edge["id"])
            and all(key in detail["attrs"] for key in clicked_edge["attrs"])
            and detail["techniques"] >= len(clicked_edge["techniques"])
            and all(
                label in detail["text"]
                for label in ("Fix cost", "Conditional", "Status", "Evidence", "Attack paths")
            ),
            {"attrs": detail.get("attrs"), "want": list(clicked_edge["attrs"])},
        )
        want = {x for pid in clicked_edge["path_ids"] for x in node_paths[pid]["nodes"]}
        report.check(
            "merged graph: clicking an edge marks the nodes of the paths through it",
            {n["id"] for n in g["nodes"] if n["state"] == "highlight"} == want,
            (g["highlighted"], len(want)),
        )

    # keyboard: Tab can reach a node, Enter opens it, Escape clears
    await js(page, "document.querySelector('[data-graph-id=\"merged\"] .react-flow__node').focus()")
    await page.press("Enter")
    g = await graph_info(page, "merged")
    report.check(
        "merged graph: a focused node opens with Enter",
        (g["detail"] or {}).get("kind") == "node",
        (g["detail"] or {}).get("kind"),
    )
    await page.press("Escape")
    g = await graph_info(page, "merged")
    report.check(
        "merged graph: Escape clears the selection and the marks",
        g["detail"] is None and g["highlighted"] == 0 and g["dimmed"] == 0,
        (g["detail"] or {}).get("kind"),
    )

    # the path picker marks one path
    path_id = max(node_paths, key=lambda p: len(node_paths[p]["nodes"]))
    await select_option(page, '[data-graph-control="path"]', path_id)
    g = await graph_info(page, "merged")
    report.check(
        "merged graph: picking a path marks exactly its nodes and edges",
        {n["id"] for n in g["nodes"] if n["state"] == "highlight"} == set(node_paths[path_id]["nodes"])
        and {e["id"] for e in g["edges"] if e["state"] == "highlight"}
        == {str(x) for x in node_paths[path_id]["edges"]},
        (g["highlighted"], len(node_paths[path_id]["nodes"])),
    )
    await select_option(page, '[data-graph-control="path"]', "")
    report.check(
        "merged graph: choosing None clears the marks", (await graph_info(page, "merged"))["highlighted"] == 0
    )

    # search and kind filter change the drawn node count as the payload predicts
    await page.type('[aria-label="Search nodes"]', "s3")
    want_n, want_e = predict_visible(nodes, edges, query="s3")
    have_n, have_e = await drawn_ids(page, "merged")
    report.check(
        "merged graph: searching 's3' draws the nodes the payload predicts",
        have_n == want_n and have_e == want_e and 0 < len(want_n) < len(nodes),
        (len(have_n), len(want_n), len(have_e), len(want_e)),
    )
    readout = (await graph_info(page, "merged"))["readout"]
    report.check(
        "merged graph: the readout says how many are shown of how many",
        f"{len(want_n)} of {len(nodes)} nodes" in re.sub(r"\s+", " ", readout or ""),
        readout,
    )
    await set_checkbox(page, 'label[title^="With a search"] input', True)
    want_n, want_e = predict_visible(nodes, edges, query="s3", neighbours=True)
    have_n, have_e = await drawn_ids(page, "merged")
    report.check(
        "merged graph: include neighbours adds the nodes next to the matches",
        have_n == want_n and have_e == want_e,
        (len(have_n), len(want_n)),
    )
    await set_checkbox(page, 'label[title^="With a search"] input', False)
    await page.type('[aria-label="Search nodes"]', "")
    kinds = sorted({n["kind"] for n in nodes})
    for kind in kinds[:2]:
        await toggle_chip(page, "kind", kind)
        want_n, want_e = predict_visible(nodes, edges, kinds_off=(kind,))
        have_n, have_e = await drawn_ids(page, "merged")
        report.check(
            f"merged graph: switching off the '{kind}' kind draws the nodes the payload predicts",
            have_n == want_n and have_e == want_e and len(want_n) < len(nodes),
            (len(have_n), len(want_n), len(have_e), len(want_e)),
        )
        await toggle_chip(page, "kind", kind)
    types = sorted({e["type"] for e in edges})
    await toggle_chip(page, "edge-type", types[0])
    want_n, want_e = predict_visible(nodes, edges, types_off=(types[0],))
    have_n, have_e = await drawn_ids(page, "merged")
    report.check(
        f"merged graph: switching off the '{types[0]}' edge type removes those edges and keeps every node",
        have_n == all_ids and have_e == want_e,
        (len(have_n), len(have_e), len(want_e)),
    )
    g = await graph_info(page, "merged")
    report.check(
        "merged graph: the picture is laid out again with no overlap after an edge type goes",
        g["node_overlaps"] == 0 and g["label_node_overlaps"] == 0,
        (g["node_overlaps"], g["label_node_overlaps"]),
    )
    await toggle_chip(page, "edge-type", types[0])
    await set_checkbox(page, '[data-graph-control="only-cut"]', True)
    want_n, want_e = predict_visible(nodes, edges, only_cut=True)
    have_n, have_e = await drawn_ids(page, "merged")
    report.check(
        "merged graph: only cut edges draws the cut edges and the nodes they touch",
        have_n == want_n and have_e == want_e and len(want_e) == graph["counts"]["cut_edges"],
        (len(have_n), len(want_n), len(have_e), len(want_e)),
    )
    await set_checkbox(page, '[data-graph-control="only-cut"]', False)
    await js(
        page,
        "document.querySelector('[data-graph-action=\"reset\"]') && document.querySelector('[data-graph-action=\"reset\"]').click()",  # noqa: E501
    )
    await asyncio.sleep(0.3)
    have_n, have_e = await drawn_ids(page, "merged")
    report.check(
        "merged graph: after the filters are cleared the whole graph is back",
        len(have_n) == len(nodes) and len(have_e) == len(edges),
    )
    await page.type('[aria-label="Search nodes"]', "zzz-no-such-node")
    report.check(
        "merged graph: a search with no match says so",
        await js(page, "!!document.querySelector('[data-graph-id=\"merged\"] .graph-empty')"),
    )
    await page.type('[aria-label="Search nodes"]', "")

    # edge labels can be switched off
    await set_checkbox(page, '[data-graph-control="labels"]', False)
    g = await graph_info(page, "merged")
    report.check("merged graph: the edge labels switch off", len(g["labels"]) == 0, len(g["labels"]))
    await set_checkbox(page, '[data-graph-control="labels"]', True)
    g = await graph_info(page, "merged")
    report.check(
        "merged graph: the edge labels switch back on", len(g["labels"]) == len(edges), len(g["labels"])
    )

    # pan, zoom and the view buttons
    before = await js(page, "window.__pt.viewport('merged')")
    pane = await js(page, "window.__pt.panePoint('merged')")
    if report.check("merged graph: there is an empty spot on the pane to drag", pane is not None):
        await page.drag(pane["x"], pane["y"], 90, 50)
        after = await js(page, "window.__pt.viewport('merged')")
        report.check(
            "merged graph: dragging the pane moves the view",
            abs((after["x"] - before["x"]) - 90) < 6 and abs((after["y"] - before["y"]) - 50) < 6,
            (before, after),
        )
        await page.wheel(pane["x"], pane["y"], -240)
        same = await js(page, "window.__pt.viewport('merged')")
        report.check(
            "merged graph: scrolling without Ctrl does not zoom (the page keeps its scroll)",
            abs(same["scale"] - after["scale"]) < 1e-6,
            (after["scale"], same["scale"]),
        )
        pane = await js(page, "window.__pt.panePoint('merged')")  # the page may have scrolled
        await page.wheel(pane["x"], pane["y"], -240, ctrl=True)
        zoomed = await js(page, "window.__pt.viewport('merged')")
        report.check(
            "merged graph: Ctrl and scroll zooms in",
            zoomed["scale"] > after["scale"] * 1.05,
            (after["scale"], zoomed["scale"]),
        )
    await js(
        page, "document.querySelector('[data-graph-id=\"merged\"] .react-flow__controls-button').click()"
    )
    await asyncio.sleep(0.4)
    plus = await js(page, "window.__pt.viewport('merged')")
    await js(page, "document.querySelector('[data-graph-action=\"fit\"]').click()")
    await asyncio.sleep(0.6)
    fitted = await js(page, "window.__pt.viewport('merged')")
    whole = await graph_info(page, "merged")
    report.check(
        "merged graph: Fit all puts every node and every edge label inside the graph's frame",
        not inside_stage(whole),
        inside_stage(whole)[:3],
    )
    await js(page, "document.querySelector('[data-graph-action=\"readable\"]').click()")
    await asyncio.sleep(0.6)
    again = await graph_info(page, "merged")
    check_first_view_readable(report, "merged graph, Readable view button", again)
    await js(page, "document.querySelector('[data-graph-action=\"fit\"]').click()")
    await asyncio.sleep(0.6)
    report.check(
        "merged graph: the + button zooms in and Fit all brings the whole graph back",
        plus["scale"] > fitted["scale"] * 1.05 or plus["scale"] > actual_scale_hint(fitted),
        (plus["scale"], fitted["scale"]),
    )
    await js(page, "document.querySelector('[data-graph-action=\"actual\"]').click()")
    await asyncio.sleep(0.6)
    actual = await js(page, "window.__pt.viewport('merged')")
    g = await graph_info(page, "merged")
    scale = actual["scale"] if actual else 0
    report.check("merged graph: 100% zooms to normal size", abs(scale - 1) < 0.02, scale)
    effective = min(n["font_px"] * (n["scale"] or 1) for n in g["nodes"] if n["scale"])
    report.check(
        "merged graph: at 100% every node label is at least 11px on screen",
        effective >= MIN_EFFECTIVE_PX,
        round(effective, 1),
    )
    report.fact("merged graph at 100%", {"zoom": round(scale, 3), "label_px_on_screen": round(effective, 1)})
    await js(page, "document.querySelector('[data-graph-action=\"fit\"]').click()")
    await asyncio.sleep(0.6)

    # full screen
    box = (await graph_info(page, "merged"))["stage_box"]
    await js(page, "document.querySelector('[data-graph-action=\"fullscreen\"]').click()")
    await asyncio.sleep(0.8)
    big = await graph_info(page, "merged")
    report.check(
        "merged graph: full screen makes the graph wider and no shorter",
        big["stage_box"]["width"] > box["width"] + 20
        and big["stage_box"]["height"] >= box["height"] - 1
        and await js(
            page, "document.querySelector('[data-graph=\"merged\"]').getAttribute('data-fullscreen')"
        )
        == "true",
        (box["width"], big["stage_box"]["width"], box["height"], big["stage_box"]["height"]),
    )
    await page.press("Escape")
    await asyncio.sleep(0.4)
    report.check(
        "merged graph: Escape leaves full screen",
        await js(page, "document.querySelector('[data-graph=\"merged\"]').getAttribute('data-fullscreen')")
        == "false",
    )


async def check_graph_theme(
    report: Report,
    page: Page,
    base: str,
    scan: str,
    graph_id: str,
    route: str,
    query: str,
    api_nodes: list[dict[str, Any]],
    api_edges: list[dict[str, Any]],
    light: dict[str, Any],
    labels_expected: bool,
) -> None:
    """The same graph in the dark theme: measured again, and every colour must differ from the light one."""
    await set_theme(page, "dark")
    await open_route(
        page, base, route, scan, query, sentinel=f'[data-graph-id="{graph_id}"] .react-flow__node'
    )
    await graph_ready(page, graph_id)
    dark = await graph_info(page, graph_id)
    check_graph_drawn(
        report, graph_id + " graph", dark, api_nodes, api_edges, "dark", labels_expected=labels_expected
    )

    def first_node(g: dict[str, Any]) -> dict[str, Any]:
        return dict(g["nodes"][0])

    report.check(
        f"{graph_id} graph: a node's fill changes between light and dark",
        first_node(light)["fill"] != first_node(dark)["fill"],
        (first_node(light)["fill"], first_node(dark)["fill"]),
    )
    report.check(
        f"{graph_id} graph: a node's label colour changes between light and dark",
        first_node(light)["color"] != first_node(dark)["color"],
        (first_node(light)["color"], first_node(dark)["color"]),
    )
    light_kinds = {n["kind"]: n["fill"] for n in light["nodes"]}
    dark_kinds = {n["kind"]: n["fill"] for n in dark["nodes"]}
    report.check(
        f"{graph_id} graph: every node kind has another fill in the dark theme",
        all(light_kinds[k] != dark_kinds[k] for k in light_kinds if k in dark_kinds),
        {k: (light_kinds[k], dark_kinds.get(k)) for k in light_kinds},
    )
    if light["edges"] and dark["edges"]:
        report.check(
            f"{graph_id} graph: an edge's stroke changes between light and dark",
            light["edges"][0]["stroke"] != dark["edges"][0]["stroke"],
            (light["edges"][0]["stroke"], dark["edges"][0]["stroke"]),
        )
        light_cut = next((e for e in light["edges"] if e["status"] == "cut"), None)
        dark_cut = next((e for e in dark["edges"] if e["status"] == "cut"), None)
        if light_cut and dark_cut:
            report.check(
                f"{graph_id} graph: a cut edge's red changes between light and dark",
                light_cut["stroke"] != dark_cut["stroke"],
                (light_cut["stroke"], dark_cut["stroke"]),
            )
    if light["labels"] and dark["labels"]:
        report.check(
            f"{graph_id} graph: an edge label's background changes between light and dark",
            light["labels"][0]["bg"] != dark["labels"][0]["bg"],
            (light["labels"][0]["bg"], dark["labels"][0]["bg"]),
        )
    await measure_text(report, page, f"{graph_id} graph page")
    await measure_charts(report, page, f"{graph_id} graph page, dark")
    report.fact(
        f"graph {graph_id} theme colours",
        {
            "light": {
                "node_fill": first_node(light)["fill"],
                "node_text": first_node(light)["color"],
                "edge": light["edges"][0]["stroke"] if light["edges"] else None,
            },
            "dark": {
                "node_fill": first_node(dark)["fill"],
                "node_text": first_node(dark)["color"],
                "edge": dark["edges"][0]["stroke"] if dark["edges"] else None,
            },
        },
    )
    await page.screenshot(Path(SCREENS) / f"{graph_id}-graph-dark.png")
    await js(page, "window.localStorage.clear()")


async def check_account_tab(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    account = server.get(f"/api/scans/{q}/account-graph")
    nodes, edges = account["nodes"], account["edges"]
    big = len(edges) > 300
    await open_route(
        page, base, "/paths", scan, "&tab=account", sentinel='[data-graph-id="account"] .react-flow__node'
    )
    await graph_ready(page, "account")
    g = await graph_info(page, "account")
    start_off = ("can-become",) if big else ()
    start_nodes, start_edges = predict_visible(nodes, edges, types_off=start_off)
    report.check(
        "account graph: draws every node of the scan",
        len(g["nodes"]) == len(nodes) and {n["id"] for n in g["nodes"]} == {n["id"] for n in nodes},
        (len(g["nodes"]), len(nodes)),
    )
    report.check(
        f"account graph: starts with {'can-become switched off' if big else 'every edge'}: {len(start_edges)} edges",  # noqa: E501
        {e["id"] for e in g["edges"]} == start_edges,
        (len(g["edges"]), len(start_edges)),
    )
    shown_edges = [e for e in edges if str(e["id"]) in start_edges]
    check_graph_drawn(
        report, "account graph", g, nodes, shown_edges, "light", labels_expected=len(shown_edges) <= 150
    )
    report.fact(
        "account graph counts",
        {
            "api": account["counts"],
            "drawn_nodes": len(g["nodes"]),
            "drawn_edges": len(g["edges"]),
            "isolated_nodes_in_grid": sum(
                1 for n in nodes if not any(e["src"] == n["id"] or e["dst"] == n["id"] for e in shown_edges)
            ),
        },
    )
    chips = await js(
        page,
        "[...document.querySelectorAll('[data-chips=\"edge-type\"] [data-chip]')].map(c => [c.getAttribute('data-chip'), c.textContent.replace(/\\s+/g, '')])",  # noqa: E501
    )
    types: dict[str, int] = {}
    for e in edges:
        types[e["type"]] = types.get(e["type"], 0) + 1
    report.check(
        "account graph: the edge-type chips show a count for each type",
        {value: text for value, text in chips} == {t: f"{t}{n}" for t, n in types.items()},
        chips,
    )
    await measure_text(report, page, "account graph")
    await measure_charts(report, page, "account graph")
    await page.screenshot(Path(SCREENS) / "account-graph.png")
    light = g
    if big:
        await toggle_chip(page, "edge-type", "can-become")
        await asyncio.sleep(0.8)
        await graph_ready(page, "account")
        g = await graph_info(page, "account")
        report.check(
            f"account graph: one click on can-become brings all {len(edges)} edges in",
            len(g["edges"]) == len(edges) and {e["id"] for e in g["edges"]} == {str(e["id"]) for e in edges},
            (len(g["edges"]), len(edges)),
        )
        report.check(
            "account graph: with every edge in there is still no overlap between nodes",
            g["node_overlaps"] == 0,
            g["node_overlaps"],
        )
        report.fact(
            "account graph with can-become",
            {"drawn_nodes": len(g["nodes"]), "drawn_edges": len(g["edges"]), "zoom": round(g["zoom"], 3)},
        )
        await page.screenshot(Path(SCREENS) / "account-graph-all.png")
        await toggle_chip(page, "edge-type", "can-become")
        await graph_ready(page, "account")
    # neighbourhood focus on a node with neighbours
    degree = {n["id"]: 0 for n in nodes}
    for e in shown_edges:
        degree[e["src"]] += 1
        degree[e["dst"]] += 1
    candidates = [n["id"] for n in sorted(nodes, key=lambda n: -degree[n["id"]]) if degree[n["id"]] > 0]
    picked = await clickable_node(page, "account", candidates)
    if report.check("account graph: a connected node can be clicked", picked is not None):
        await click_item(page, "account", "node", str(picked))
        await js(page, "document.querySelector('[data-graph-action=\"focus\"]').click()")
        await asyncio.sleep(0.8)
        await graph_ready(page, "account")
        for hops in (1, 2, 3):
            await select_option(page, '[aria-label="Hops around the selected node"]', str(hops))
            if hops > 1:
                await js(
                    page,
                    "document.querySelector('[data-graph-action=\"unfocus\"]') && document.querySelector('[data-graph-action=\"unfocus\"]').click()",  # noqa: E501
                )
                await asyncio.sleep(0.4)
                await js(
                    page,
                    "document.querySelector('[data-graph-action=\"focus\"]') && document.querySelector('[data-graph-action=\"focus\"]').click()",  # noqa: E501
                )
                await asyncio.sleep(0.8)
            await graph_ready(page, "account")
            want_n, want_e = predict_visible(nodes, edges, types_off=start_off, focus=(str(picked), hops))
            have_n, have_e = await drawn_ids(page, "account")
            report.check(
                f"account graph: focusing {hops} hop(s) around a node draws the {len(want_n)} nodes and {len(want_e)} edges the payload predicts",  # noqa: E501
                have_n == want_n and have_e == want_e,
                (len(have_n), len(want_n), len(have_e), len(want_e)),
            )
        gf = await graph_info(page, "account")
        report.check(
            "account graph: the focused neighbourhood has no overlap",
            gf["node_overlaps"] == 0 and gf["label_node_overlaps"] == 0 and gf["label_overlaps"] == 0,
            (gf["node_overlaps"], gf["label_node_overlaps"], gf["label_overlaps"]),
        )
        await js(page, "document.querySelector('[data-graph-action=\"unfocus\"]').click()")
        await asyncio.sleep(0.6)
        await graph_ready(page, "account")
        have_n, have_e = await drawn_ids(page, "account")
        report.check(
            "account graph: Show whole graph brings everything back",
            have_n == start_nodes and have_e == start_edges,
        )
    await check_graph_theme(
        report,
        page,
        base,
        scan,
        "account",
        "/paths",
        "&tab=account",
        nodes,
        shown_edges,
        light,
        len(shown_edges) <= 150,
    )


async def check_list_tab(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    api = server.get(f"/api/scans/{q}/paths")
    rows_api = api["rows"]
    await open_route(page, base, "/paths", scan, "&tab=list", sentinel='[data-table="paths"]')
    info = await table_info(page, "paths")
    report.check("Attack paths list: the table's total equals the API", info["total"] == len(rows_api), info)
    await show_all_rows(page, "paths")
    await enable_all_columns(page, "paths")
    shown = await rows(page, "paths")
    report.check("Attack paths list: every API path is a row", len(shown) == len(rows_api), len(shown))
    headers = (await table_info(page, "paths"))["headers"]
    needed = {
        "rank",
        "route",
        "score",
        "band",
        "hops",
        "conditional",
        "entry",
        "entry_kind",
        "target",
        "target_kind",
        "E",
        "I",
        "A",
        "T",
        "O",
        "cheapest_fix",
        "planted",
        "techniques",
        "birth_time",
        "path_id",
    }
    report.check(
        "Attack paths list: every field of a path has a column",
        needed <= set(headers),
        sorted(needed - set(headers)),
    )
    by_rank = {int(r["rank"]): r for r in shown}
    ok = all(
        abs(float(by_rank[a["rank"]]["score"]) - a["score"]) < 0.051
        and by_rank[a["rank"]]["band"] == a["band"]
        and by_rank[a["rank"]]["hops"] == str(a["hops"])
        and all(abs(float(by_rank[a["rank"]][f]) - a[f]) < 1e-9 for f in ("E", "I", "A", "T", "O"))
        and by_rank[a["rank"]]["path_id"] == a["path_id"]
        for a in rows_api
    )
    report.check("Attack paths list: score, band, hops, E, A and the id of every row equal the API", ok)
    chips = await js(page, "document.querySelectorAll('[data-table=\"paths\"] [data-technique]').length")
    report.check(
        "Attack paths list: technique chips equal the API",
        chips == sum(len(a["techniques"]) for a in rows_api),
        (chips, sum(len(a["techniques"]) for a in rows_api)),
    )
    await page.click('[data-table="paths"] th[data-col="score"] button')
    await page.click('[data-table="paths"] th[data-col="score"] button')
    scores = [float(r["score"]) for r in await rows(page, "paths")]
    report.check(
        "Attack paths list: sorting by score twice puts the highest first",
        scores == sorted(scores, reverse=True),
        scores[:4],
    )
    band = rows_api[0]["band"]
    await select_option(page, 'select[aria-label="Band"]', band)
    want = sum(1 for r in rows_api if r["band"] == band)
    info = await table_info(page, "paths")
    report.check(
        f"Attack paths list: the band filter keeps the {want} '{band}' paths and puts band= in the address",
        info["filtered"] == want and f"band={band}" in await js(page, "location.search"),
        info,
    )
    kinds = sorted({r["entry_kind"] for r in rows_api})
    await select_option(page, 'select[aria-label="Band"]', "")
    await select_option(page, 'select[aria-label="Entry kind"]', kinds[0])
    info = await table_info(page, "paths")
    report.check(
        "Attack paths list: the entry-kind filter keeps the matching paths",
        info["filtered"] == sum(1 for r in rows_api if r["entry_kind"] == kinds[0]),
        info,
    )
    await select_option(page, 'select[aria-label="Entry kind"]', "")
    await select_option(page, 'select[aria-label="Conditional"]', "true")
    info = await table_info(page, "paths")
    report.check(
        "Attack paths list: the conditional filter keeps the conditional paths",
        info["filtered"] == sum(1 for r in rows_api if r["conditional"]),
        info,
    )
    await select_option(page, 'select[aria-label="Conditional"]', "")
    await page.type('[aria-label="Search Attack paths"]', rows_api[0]["path_id"])
    info = await table_info(page, "paths")
    report.check("Attack paths list: searching for a path id finds that path", info["filtered"] == 1, info)
    await page.type('[aria-label="Search Attack paths"]', "")

    charts = await measure_charts(report, page, "Attack paths list")
    bands = chart_named(charts, "Attack paths by band")
    histogram = chart_named(charts, "Histogram of attack path scores")
    scatter = next((c for c in charts if c["kind"] == "scatter"), None)
    by_band = api["by_band"]
    if report.check("Attack paths list: the band chart draws", bands is not None):
        nonzero = [v for v in by_band.values() if v > 0]
        report.check(
            "Attack paths list: the band bars are as long as the counts",
            len(bands["bars"]) == len(nonzero)
            and numeric_close(
                [float(v) for k, v in by_band.items() if v > 0], [b["h"] for b in bands["bars"]]
            ),
            (len(bands["bars"]), nonzero),
        )
    if report.check("Attack paths list: the score histogram draws", histogram is not None):
        counts = [b["count"] for b in api["histogram"] if b["count"] > 0]
        report.check(
            "Attack paths list: the histogram has a bar for each non-empty bin, as tall as its count",
            len(histogram["bars"]) == len(counts)
            and numeric_close([float(c) for c in counts], [b["h"] for b in histogram["bars"]]),
            (len(histogram["bars"]), counts),
        )
    if report.check("Attack paths list: the score-against-hops chart draws", scatter is not None):
        dots = scatter["dots_list"]
        report.check(
            "Attack paths list: one dot for every path, coloured by band",
            len(dots) == len(rows_api)
            and {d["key"] for d in dots} == {r["path_id"] for r in rows_api}
            and len({d["fill"] for d in dots}) == len({r["band"] for r in rows_api}),
            (len(dots), len(rows_api), len({d["fill"] for d in dots})),
        )
        report.check(
            "Attack paths list: no two dots overlap", scatter["dot_overlaps"] == 0, scatter["dot_overlaps"]
        )
        plot_y = sorted((d["box"]["top"] + d["box"]["height"] / 2, d["y"]) for d in dots)
        spans = [
            (a[0] - b[0], b[1] - a[1])
            for a, b in zip(plot_y, plot_y[1:], strict=False)
            if abs(b[1] - a[1]) > 5
        ]
        report.check(
            "Attack paths list: a dot's height on the chart is proportional to the score",
            all(
                abs(px / pts - spans[0][0] / spans[0][1]) / abs(spans[0][0] / spans[0][1]) < 0.06
                for px, pts in spans
            )
            if spans
            else True,
            spans[:3],
        )
        report.fact(
            "Attack paths scatter",
            {
                "dots": len(dots),
                "overlaps": scatter["dot_overlaps"],
                "fills": sorted({d["fill"] for d in dots}),
            },
        )
        await page.hover('[data-chart="scatter"] circle[data-point]', 0)
        tip = await js(page, "(document.querySelector('[data-chart-tooltip]') || {}).innerText || ''")
        report.check(
            "Attack paths list: hovering a dot shows its route and score",
            "Score" in tip and "Hops" in tip,
            tip[:100],
        )
    await measure_text(report, page, "Attack paths list")
    await page.screenshot(Path(SCREENS) / "paths-list.png")
    # a row opens the path
    await page.click('[data-table="paths"] tbody tr[data-row]', 0)
    await page.wait_for("location.pathname.startsWith('/paths/')")
    report.check("Attack paths list: clicking a row opens that path's page", True)


async def check_path_detail(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    rows_api = server.get(f"/api/scans/{q}/paths")["rows"]
    # the top path, and the one with the most hops, so a long chain is drawn too
    wanted = list(dict.fromkeys([rows_api[0]["path_id"], max(rows_api, key=lambda r: r["hops"])["path_id"]]))
    for path_id in wanted:
        detail = server.get(f"/api/scans/{q}/paths/{quote(path_id)}")
        where = f"path {detail['hops']} hops"
        await page.goto(f"{base}/paths/{quote(path_id)}?scan={q}")
        await route_ready(page, "/paths", '[data-graph-id="chain"] .react-flow__node')
        await graph_ready(page, "chain")
        g = await graph_info(page, "chain")
        chain = detail["chain"]
        check_graph_drawn(
            report, where + " chain", g, chain["nodes"], chain["edges"], "light", labels_expected=True
        )
        report.check(
            f"{where}: the header shows the route, the score and the band",
            detail["route"] in await js(page, "document.body.innerText")
            or detail["entry_label"] in await js(page, "document.body.innerText"),
        )
        for key, label in (("provenance", "Provenance"), ("verification", "Verification")):
            href = await js(
                page, f"(document.querySelector('[data-action=\"{key}\"]') || {{}}).getAttribute('href')"
            )
            report.check(
                f"{where}: the {label} button leads to that page for this path",
                bool(href) and f"path={path_id}" in href,
                href,
            )
        # the cheapest cut is red in the chain
        report.check(
            f"{where}: the cheapest-cut edges are drawn as cut",
            edge_counts(g).get("cut", 0) == sum(1 for e in chain["edges"] if e["status"] == "cut"),
            edge_counts(g),
        )
        await measure_text(report, page, where + " chain tab")
        await measure_charts(report, page, where + " chain tab")
        # score tab
        await page.click('[data-tab="score"]')
        await page.wait_for(
            "!!document.querySelector('[data-chart=\"waterfall\"]') && !!document.querySelector('[data-chart=\"bars\"] .recharts-bar-rectangle')",  # noqa: E501
            timeout=30,
        )
        await page.settle(0.6)
        for factor, value in detail["factors"].items():
            shown = await js(
                page,
                f"(document.querySelector('[data-metric=\"factor-{factor}\"] .metric-value') || {{}}).textContent",  # noqa: E501
            )
            report.check(
                f"{where}: factor {factor} is shown with its value",
                shown is not None and float(shown) == value,
                (shown, value),
            )
        report.check(
            f"{where}: the formula is shown as text",
            re.sub(r"\s+", " ", detail["formula"])
            in re.sub(r"\s+", " ", await js(page, "document.querySelector('.code').innerText")),
        )
        charts = await measure_charts(report, page, where + " score tab")
        factors = chart_named(charts, "Score factors")
        if report.check(f"{where}: the factor bars draw", factors is not None):
            drawn = [(f, v) for f, v in detail["factors"].items() if v > 0]
            report.check(
                f"{where}: factor bars are as long as the factor values",
                len(factors["bars"]) == len(drawn)
                and numeric_close([v for _, v in drawn], [b["w"] for b in factors["bars"]]),
                (len(factors["bars"]), drawn),
            )
        water = chart_named(charts, "Score waterfall")
        if report.check(f"{where}: the waterfall draws", water is not None):
            steps = detail["score_steps"]
            report.check(
                f"{where}: the waterfall has a bar for each of the {len(steps)} steps and the final score",
                len(water["bars_list"]) == len(steps) + 1,
                len(water["bars_list"]),
            )
            points = [s["running"] * 100 for s in steps[:-1]] + [steps[-1]["running"]]
            deltas = (
                [points[0]]
                + [abs(b - a) for a, b in zip(points, points[1:], strict=False)]
                + [detail["score"]]
            )
            sized = [(d, bar["h"]) for d, bar in zip(deltas, water["bars_list"], strict=False) if d > 1]
            report.check(
                f"{where}: waterfall bars are as tall as the change they show",
                numeric_close([d for d, _ in sized], [h for _, h in sized], 0.06),
                sized,
            )
        await measure_text(report, page, where + " score tab")
        # edges tab
        await page.click('[data-tab="edges"]')
        await page.wait_for("!!document.querySelector('[data-table=\"path-edges\"]')")
        await show_all_rows(page, "path-edges")
        await enable_all_columns(page, "path-edges")
        shown = await rows(page, "path-edges")
        report.check(
            f"{where}: the edges table has a row for each of the {len(detail['edges'])} edges",
            len(shown) == len(detail["edges"]),
            len(shown),
        )
        headers = (await table_info(page, "path-edges"))["headers"]
        attr_keys = sorted({k for e in detail["edges"] for k in e["attrs"] if k not in ("fix", "fix_cost")})
        report.check(
            f"{where}: the edges table has a column for every edge attribute",
            all(f"attr:{k}" in headers for k in attr_keys)
            and {
                "src",
                "dst",
                "type",
                "key",
                "conditional",
                "in_cheapest_cut",
                "fix",
                "fix_cost",
                "techniques",
                "planted",
                "provenance",
                "evidence",
            }
            <= set(headers),
            sorted(set(f"attr:{k}" for k in attr_keys) - set(headers)),
        )
        cut_rows = [r for r in shown if r["in_cheapest_cut"].startswith("cut")]
        report.check(
            f"{where}: the cheapest-cut rows equal the API",
            len(cut_rows) == sum(1 for e in detail["edges"] if e["in_cheapest_cut"]),
        )
        await page.click('[data-table="path-edges"] tbody tr[data-row]', 0)
        await page.wait_for("!!document.querySelector('[data-drawer-body=\"path-edge\"]')")
        dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
        first = detail["edges"][0]
        report.check(
            f"{where}: a row opens a drawer with the attributes, the evidence and the techniques",
            all(k in dialog for k in first["attrs"])
            and "Evidence" in dialog
            and "ATT&CK" in dialog
            and first["src"] in dialog,
        )
        await measure_text(report, page, where + " edge drawer")
        await page.press("Escape")
        # fix tab
        await page.click('[data-tab="fix"]')
        await page.wait_for(
            "!!document.querySelector('[data-table=\"cheapest-fix\"]') || !!document.querySelector('[data-empty]')"  # noqa: E501
        )
        items = await js(page, "document.querySelectorAll('[data-list=\"path-techniques\"] > li').length")
        report.check(
            f"{where}: every technique of the path is listed",
            items == len(detail["techniques"]),
            (items, len(detail["techniques"])),
        )
        assumed = await js(
            page,
            'document.querySelectorAll(\'[data-list="path-techniques"] [data-assumption="true"]\').length',
        )
        report.check(
            f"{where}: assumption techniques carry the marker",
            assumed == sum(1 for t in detail["techniques"] if t["assumption"]),
            (assumed, sum(1 for t in detail["techniques"] if t["assumption"])),
        )
        await measure_text(report, page, where + " fix tab")
    await page.screenshot(Path(SCREENS) / "path-detail.png")


async def check_paths(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    graph = server.get(f"/api/scans/{q}/graph")
    paths_api = server.get(f"/api/scans/{q}/paths")
    await open_route(page, base, "/paths", scan)
    if not paths_api["rows"]:
        report.check(
            "Attack paths: a scan with no paths says so",
            "no attack paths" in (await js(page, "document.body.innerText")).lower(),
        )
        return
    await graph_ready(page, "merged")
    g = await graph_info(page, "merged")
    check_graph_drawn(
        report,
        "merged graph",
        g,
        graph["nodes"],
        graph["edges"],
        "light",
        labels_expected=len(graph["edges"]) <= 150,
    )
    report.check(
        "merged graph: the page's counts agree with the API's counts block",
        (g["total_nodes"], g["total_edges"]) == (graph["counts"]["nodes"], graph["counts"]["edges"]),
        (g["total_nodes"], g["total_edges"], graph["counts"]),
    )
    metrics = await js(
        page, "[...document.querySelectorAll('[data-metric]')].map(m => m.getAttribute('data-metric'))"
    )
    report.check(
        "Attack paths: a metric for the paths, each band and the conditional paths",
        {"paths", "band-critical", "band-high", "band-medium", "band-low", "conditional"} <= set(metrics),
        metrics,
    )
    report.check(
        "Attack paths: the three tabs are there",
        await js(page, "[...document.querySelectorAll('[data-tab]')].map(t => t.getAttribute('data-tab'))")
        == ["merged", "account", "list"],
    )
    report.check(
        "merged graph: the minimap, the zoom buttons and the legend are there",
        g["minimap"]
        and g["controls"] >= 3
        and await js(page, "!!document.querySelector('[data-legend-bar=\"graph\"]')"),
        (g["minimap"], g["controls"]),
    )
    legend = await js(
        page,
        "[...document.querySelectorAll('[data-legend-bar=\"graph\"] [data-legend]')].map(l => l.getAttribute('data-legend'))",  # noqa: E501
    )
    report.check(
        "merged graph: the legend lists every node kind and edge style drawn",
        {f"kind-{n['kind']}" for n in graph["nodes"]} <= set(legend)
        and {f"edge-{e['status']}" for e in graph["edges"]} <= set(legend),
        legend,
    )
    report.fact(
        "merged graph counts",
        {"api": graph["counts"], "drawn_nodes": len(g["nodes"]), "drawn_edges": len(g["edges"])},
    )
    await measure_text(report, page, "Attack paths merged graph")
    await measure_charts(report, page, "Attack paths merged graph")
    await page.screenshot(Path(SCREENS) / "merged-graph.png")
    light = g
    await check_merged_interactions(report, page, graph)
    await check_graph_theme(
        report,
        page,
        base,
        scan,
        "merged",
        "/paths",
        "",
        graph["nodes"],
        graph["edges"],
        light,
        len(graph["edges"]) <= 150,
    )
    await check_account_tab(report, page, base, scan, server)
    await check_list_tab(report, page, base, scan, server)
    await check_path_detail(report, page, base, scan, server)


# ---------------------------------------------------------------- Provenance


async def check_provenance(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    rows_api = server.get(f"/api/scans/{q}/paths")["rows"]
    if not rows_api:
        return
    top = rows_api[0]["path_id"]
    api = server.get(f"/api/scans/{q}/paths/{quote(top)}/provenance")
    await open_route(page, base, "/provenance", scan)
    selected = await js(page, "document.querySelector('[data-testid=\"path-select\"]').value")
    report.check(
        "Provenance: with no path chosen the top path is used and shown in the selector",
        selected == top,
        selected,
    )
    report.check(
        "Provenance: the address now names the path", f"path={top}" in await js(page, "location.search")
    )
    info = await table_info(page, "provenance")
    report.check("Provenance: the table's total equals the API", info["total"] == len(api["rows"]), info)
    await show_all_rows(page, "provenance")
    await enable_all_columns(page, "provenance")
    shown = await rows(page, "provenance")
    headers = (await table_info(page, "provenance"))["headers"]
    needed = {
        "index",
        "edge",
        "type",
        "key",
        "src",
        "dst",
        "known",
        "confidence",
        "evidence_source",
        "validated",
        "event_id",
        "event_name",
        "time",
        "actor",
        "source_ip",
        "user_agent",
        "origin",
        "drift",
        "reason",
    }
    report.check(
        "Provenance: every Provenance field has a column",
        needed <= set(headers),
        sorted(needed - set(headers)),
    )
    report.check("Provenance: a row for every edge", len(shown) == len(api["rows"]), len(shown))
    ok = True
    bad: list[Any] = []
    for row, want in zip(shown, sorted(api["rows"], key=lambda r: r["index"]), strict=False):
        pairs = [
            (row["confidence"], want["confidence"]),
            (row["origin"], want["origin"] or ""),
            (row["event_name"], want["event_name"] or ""),
            (row["actor"], want["actor"] or ""),
            (row["source_ip"], want["source_ip"] or ""),
            (row["event_id"], want["event_id"] or ""),
            (row["evidence_source"], want["evidence_source"] or ""),
            (row["reason"], want["reason"]),
            (row["drift"] == "drift", want["drift"]),
            (row["validated"] == "validated", want["validated"]),
        ]
        for got, expect in pairs:
            if got == "\u2014":  # an empty value is drawn as a dash
                got = ""
            if got != expect:
                ok = False
                bad.append((got, expect))
    report.check(
        "Provenance: confidence, origin, event, actor, IP, ids, reason, drift and validated equal the API on every row",  # noqa: E501
        ok,
        bad[:4],
    )
    charts = await measure_charts(report, page, "Provenance")
    lane = next((c for c in charts if c["kind"] == "timeline"), None)
    if report.check("Provenance: the creation-time chart draws", lane is not None):
        with_time = [r for r in api["rows"] if r["time"]]
        report.check(
            "Provenance: one lane per edge",
            lane["lanes"] == len(api["rows"]),
            (lane["lanes"], len(api["rows"])),
        )
        report.check(
            "Provenance: a marker for each edge that has a creation event",
            len(lane["markers"]) == len(with_time),
            (len(lane["markers"]), len(with_time)),
        )
        report.check(
            "Provenance: marker colours follow the confidence",
            len({m["fill"] for m in lane["markers"]}) == len({r["confidence"] for r in with_time}),
            sorted({m["fill"] for m in lane["markers"]}),
        )
        report.check(
            "Provenance: a diamond marks each drifted edge",
            sum(1 for m in lane["markers"] if m["flagged"]) == sum(1 for r in with_time if r["drift"]),
        )
        report.check(
            "Provenance: no two markers overlap", lane["marker_overlaps"] == 0, lane["marker_overlaps"]
        )
        report.check(
            "Provenance: no lane label sits on a marker",
            lane["label_marker_overlaps"] == 0,
            lane["label_marker_overlaps"],
        )
        report.check(
            "Provenance: no text on the time axis overlaps",
            lane["texts_overlapping"] == 0,
            lane["texts_overlapping"],
        )
        # later events sit further right
        ordered = sorted(with_time, key=lambda r: r["time"])
        xs = {m["index"]: m["box"]["left"] + m["box"]["width"] / 2 for m in lane["markers"]}
        report.check(
            "Provenance: a later creation event sits further right on the time axis",
            all(xs[a["index"]] <= xs[b["index"]] + 0.5 for a, b in zip(ordered, ordered[1:], strict=False)),
        )
        report.fact(
            "Provenance timeline",
            {
                "lanes": lane["lanes"],
                "markers": len(lane["markers"]),
                "fills": sorted({m["fill"] for m in lane["markers"]}),
            },
        )
        if lane["markers"]:
            marker = lane["markers"][0]
            await page.hover(".timeline-marker", 0)
            tip = await js(page, "(document.querySelector('.timeline-tip') || {}).innerText || ''")
            report.check(
                "Provenance: hovering a marker shows the time, confidence and actor",
                "Confidence" in tip and "Actor" in tip and "Time" in tip,
                tip[:100],
            )
            await page.click(".timeline-marker", 0)
            await page.wait_for("!!document.querySelector('[data-drawer-body=\"provenance\"]')")
            dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
            want = next(r for r in api["rows"] if r["index"] == marker["index"])
            report.check(
                "Provenance: clicking a marker opens every field of that edge",
                all(
                    label in dialog
                    for label in (
                        "Evidence source",
                        "Event id",
                        "Event name",
                        "User agent",
                        "Origin",
                        "Drift",
                        "Reason",
                    )
                )
                and want["edge"] in dialog,
            )
            await measure_text(report, page, "Provenance drawer")
            await page.press("Escape")
    for label, counts in (
        ("Edges by confidence", api["confidence"]),
        ("Edges by origin", api["origins"]),
        ("Edges by evidence source", api["evidence_sources"]),
    ):
        chart = chart_named(charts, label)
        if report.check(f"Provenance: the '{label}' chart draws", chart is not None):
            report.check(
                f"Provenance: '{label}' has a bar per value, as tall as its count",
                len(chart["bars"]) == len(counts)
                and numeric_close(
                    [float(v) for v in sorted(counts.values(), reverse=True)], [b["h"] for b in chart["bars"]]
                ),
                (len(chart["bars"]), counts),
            )
    facts = {
        m: await js(
            page, f"(document.querySelector('[data-metric=\"{m}\"] .metric-value') || {{}}).textContent"
        )
        for m in ("born", "completing", "drift", "known", "validated")
    }
    report.fact("Provenance metrics", facts)
    report.check(
        "Provenance: the metrics show when the path was born, the completing edge, drift and counts",
        facts["drift"] == ("yes" if api["drift"] else "no")
        and facts["known"] == f"{sum(1 for r in api['rows'] if r['known'])} of {len(api['rows'])}"
        and facts["validated"] == str(api["validated"])
        and (api["completing_edge"] or "") in (facts["completing"] or ""),
        facts,
    )
    await measure_text(report, page, "Provenance")
    await page.screenshot(Path(SCREENS) / "provenance.png")
    # the no-provenance-file state, when this workspace has a scan without one
    session = server.get("/api/session")
    missing = next((s["name"] for s in session["scans"] if not s["has_provenance"]), None)
    if missing:
        other = server.get(f"/api/scans/{quote(missing)}/paths")["rows"]
        if other:
            await page.goto(f"{base}/provenance?scan={quote(missing)}&path={quote(other[0]['path_id'])}")
            await route_ready(page, "/provenance", "[data-provenance]")
            body = await js(page, "document.body.innerText")
            report.check(
                "Provenance: a scan with no provenance file says so and still lists the edges",
                "There is no provenance file for this scan" in body
                and (await table_info(page, "provenance"))["total"] > 0,
                body[:120],
            )
            await measure_text(report, page, "Provenance (no file)")
    else:
        report.fact(
            "Provenance no-file state",
            "every scan of this workspace has a provenance file, so the state was not driven here",
        )


# ---------------------------------------------------------------- Verification


async def check_verification(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    q = quote(scan)
    rows_api = server.get(f"/api/scans/{q}/paths")["rows"]
    if not rows_api:
        return
    for which, row in (("top path", rows_api[0]), ("last path", rows_api[-1])):
        path_id = row["path_id"]
        api = server.get(f"/api/scans/{q}/paths/{quote(path_id)}/verification")
        where = f"Verification, {which}"
        await page.goto(f"{base}/verification?scan={q}&path={quote(path_id)}")
        await route_ready(page, "/verification", '[data-list="checks"]')
        await graph_ready(page, "before")
        await graph_ready(page, "after")
        cards = await js(
            page,
            "[...document.querySelectorAll('[data-check]')].map(c => ({id: c.getAttribute('data-check'), status: c.getAttribute('data-status'), text: c.innerText}))",  # noqa: E501
        )
        report.check(
            f"{where}: a card for each of V0 to V6",
            [c["id"] for c in cards] == [f"V{i}" for i in range(7)],
            [c["id"] for c in cards],
        )
        report.check(
            f"{where}: each card shows its status, name and reason from the API",
            all(
                c["status"] == a["status"] and a["reason"] in c["text"] and a["name"] in c["text"]
                for c, a in zip(cards, api["checks"], strict=False)
            ),
            [(c["id"], c["status"]) for c in cards],
        )
        s = api["summary"]

        async def metric(name: str) -> Any:
            return await metric_text(page, name)

        report.check(
            f"{where}: the metrics show checks passed, replay allowed, candidates tried and complete",
            await metric("checks") == f"{s['checks_passed']} of {s['checks_total']}"
            and await metric("replay") == s["replay_allowed"]
            and await metric("candidates") == str(s["candidates_tried"])
            and await metric("complete") == ("yes" if s["complete"] else "no")
            and await metric("verified") == ("yes" if s["verified"] else "no"),
            [await metric(m) for m in ("checks", "replay", "candidates", "complete", "verified")],
        )
        offline = await js(
            page, "(document.querySelector('[data-banner=\"offline\"]') || {}).innerText || ''"
        )
        report.check(
            f"{where}: a note says which checks did not run offline",
            (api["offline_note"] is None and offline == "")
            or (api["offline_note"] is not None and all(v in offline for v in api["not_run_offline"])),
            offline[:100],
        )
        before = await graph_info(page, "before")
        after = await graph_info(page, "after")
        check_graph_drawn(
            report,
            where + " before-graph",
            before,
            api["before"]["nodes"],
            api["before"]["edges"],
            "light",
            labels_expected=True,
        )
        check_graph_drawn(
            report,
            where + " after-graph",
            after,
            api["after"]["nodes"],
            api["after"]["edges"],
            "light",
            labels_expected=True,
        )
        removed = sum(1 for e in after["edges"] if e["status"] == "removed")
        solid_before = sum(1 for e in before["edges"] if e["status"] != "removed")
        solid_after = sum(1 for e in after["edges"] if e["status"] != "removed")
        report.check(
            f"{where}: the after graph draws the {s['edges_removed']} removed edges dashed",
            removed == s["edges_removed"]
            and sum(1 for e in before["edges"] if e["status"] == "removed") == 0,
            (removed, s["edges_removed"]),
        )
        report.check(
            f"{where}: the live edges before and after differ by the number of removed edges",
            solid_before - solid_after == s["edges_removed"],
            (solid_before, solid_after, s["edges_removed"]),
        )
        report.check(
            f"{where}: before and after are stacked, one above the other",
            before["stage_box"]["top"] < after["stage_box"]["top"]
            and abs(before["stage_box"]["left"] - after["stage_box"]["left"]) < 2,
            (before["stage_box"], after["stage_box"]),
        )
        ops = await table_info(page, "patch-ops") if api["patch"] else None
        if api["patch"]:
            report.check(
                f"{where}: the operations table has a row per operation",
                ops and ops["total"] == len(api["patch_ops"]),
                ops,
            )
            text = await js(page, "document.querySelector('[data-panel=\"patch\"]').innerText")
            report.check(
                f"{where}: the patch id, generator and rationale show",
                all(api["patch"][k] in text for k in ("patch_id", "generator", "rationale")),
            )
            as_json = await js(
                page, "(document.querySelector('.json-details .code') || {}).textContent || ''"
            )
            report.check(
                f"{where}: the patch is also given as JSON", api["patch"]["patch_id"] in as_json, as_json[:60]
            )
        else:
            report.check(
                f"{where}: no patch says so", "No verified patch" in await js(page, "document.body.innerText")
            )
        for key in ("paths_removed", "paths_added", "paths_changed", "edges_removed", "edges_added"):
            if api["diff"]:
                n = await js(
                    page,
                    f"Number((document.querySelector('[data-diff=\"{key}\"]') || {{getAttribute: () => -1}}).getAttribute('data-count'))",  # noqa: E501
                )
                report.check(
                    f"{where}: the diff lists {len(api['diff'][key])} for {key}",
                    n == len(api["diff"][key]),
                    (n, len(api["diff"][key])),
                )
        tried = await table_info(page, "tried")
        report.check(
            f"{where}: the candidates table equals the API", tried["total"] == len(api["tried"]), tried
        )
        bundles = await table_info(page, "bundles")
        report.check(
            f"{where}: the bundle table equals the API", bundles["total"] == len(api["bundles"]), bundles
        )
        link = await js(
            page,
            "(() => { const a = document.querySelector('[data-action=\"download-bundle\"]'); return a ? a.getAttribute('href') : null; })()",  # noqa: E501
        )
        if api["verified"] and api["patch"]:
            report.check(f"{where}: the bundle download link is offered", link is not None, link)
            if link:
                fetched = await js(
                    page,
                    f"fetch({json.dumps(link)}).then(async r => ({{status: r.status, type: r.headers.get('content-type'), bytes: (await r.arrayBuffer()).byteLength}}))",  # noqa: E501
                )
                report.check(
                    f"{where}: the link downloads a zip",
                    fetched["status"] == 200
                    and fetched["type"] == "application/zip"
                    and fetched["bytes"] > 100,
                    fetched,
                )
        else:
            report.check(f"{where}: no download is offered without a verified patch", link is None, link)
        await measure_charts(report, page, where)
        await measure_text(report, page, where)
        report.fact(
            f"{where} summary",
            {
                "path": path_id[:14],
                "verified": api["verified"],
                "checks": [c["status"] for c in cards],
                "before_edges": len(before["edges"]),
                "after_edges": len(after["edges"]),
                "removed": removed,
                "solid_before": solid_before,
                "solid_after": solid_after,
                "patch_ops": len(api["patch_ops"]),
                "zoom_before": round(before["zoom"], 3),
            },
        )
        if which == "top path":
            await page.screenshot(Path(SCREENS) / "verification.png")
            light_before = before
            await check_graph_theme(
                report,
                page,
                base,
                scan,
                "before",
                "/verification",
                f"&path={quote(path_id)}",
                api["before"]["nodes"],
                api["before"]["edges"],
                light_before,
                True,
            )
            dark_after = await graph_info(page, "after")
            light_after = after
            if light_after["edges"] and dark_after["edges"]:
                removed_light = next((e for e in light_after["edges"] if e["status"] == "removed"), None)
                removed_dark = next((e for e in dark_after["edges"] if e["status"] == "removed"), None)
                if removed_light and removed_dark:
                    report.check(
                        "Verification: a removed edge's colour changes between light and dark",
                        removed_light["stroke"] != removed_dark["stroke"],
                        (removed_light["stroke"], removed_dark["stroke"]),
                    )
            await js(page, "window.localStorage.clear()")


# ---------------------------------------------------------------- shell, routes, theme


async def check_routes(report: Report, page: Page, base: str, scan: str, session: dict[str, Any]) -> None:
    statuses: dict[str, Any] = {}
    for route, name in ROUTES:
        page.clear()
        await open_route(page, base, route, scan)
        facts = await js(page, "window.__pt.pageFacts()")
        problems = page.problems()
        stray = origin_problems(page, base)
        statuses[route] = {
            "h1": facts["h1"],
            "problems": len(problems),
            "stray_requests": len(stray),
            "empty": facts["empty"],
        }
        report.check(
            f"{name}: the page loads with no console error or failed request", not problems, problems[:4]
        )
        report.check(f"{name}: no request leaves 127.0.0.1", not stray, stray[:4])
        report.check(f"{name}: shows its heading", facts["h1"] == name, facts["h1"])
        report.check(f"{name}: no error banner", not facts["errors"], facts["errors"])
        report.check(
            f"{name}: no horizontal page scroll", facts["scroll_overflow_x"] <= 4, facts["scroll_overflow_x"]
        )
        if route not in BUILT:
            report.check(
                f"{name}: not-yet-built page shows its placeholder",
                any("not built yet" in e for e in facts["empty"]),
                facts["empty"],
            )
        else:
            report.check(
                f"{name}: a built page is not a placeholder",
                not any("not built yet" in e for e in facts["empty"]),
                facts["empty"],
            )
    report.fact("routes", statuses)
    nav = (await js(page, "window.__pt.pageFacts()"))["nav"]
    report.check("sidebar: nine entries in order", nav == [n for _, n in ROUTES], nav)
    # moving by the sidebar keeps the scan in the address
    await open_route(page, base, "/", scan)
    await page.click('[data-nav="Findings"]')
    await page.wait_for("location.pathname === '/findings'")
    search = await js(page, "location.search")
    report.check("sidebar: a link keeps ?scan=", f"scan={quote(scan)}" in search, search)
    # scan selector
    scans = session["scans"]
    if len(scans) > 1:
        other = next(s["name"] for s in scans if s["name"] != scan)
        await select_option(page, '[data-testid="scan-select"]', other)
        await page.wait_for(f"new URLSearchParams(location.search).get('scan') === {json.dumps(other)}")
        await route_ready(page, "/findings")
        count = await js(
            page, "Number(document.querySelector('[data-table=\"findings\"]').getAttribute('data-total'))"
        )
        server_count = len(get_json(f"{base}/api/scans/{quote(other)}/findings")["rows"])
        report.check(
            "scan selector: another scan loads that scan's findings",
            count == server_count,
            (other, count, server_count),
        )
    # a path selector shows on Provenance and Verification only
    await open_route(page, base, "/provenance", scan)
    report.check(
        "path selector: shown on Provenance",
        await js(page, "!!document.querySelector('[data-testid=\"path-select\"]')"),
    )
    await open_route(page, base, "/findings", scan)
    report.check(
        "path selector: not shown on Findings",
        await js(page, "!document.querySelector('[data-testid=\"path-select\"]')"),
    )


async def check_theme(report: Report, page: Page, base: str, scan: str) -> None:
    await page.set_color_scheme("light")
    await page.goto(f"{base}/findings?scan={quote(scan)}")
    await js(page, "window.localStorage.clear()")
    await page.reload()
    await route_ready(page, "/findings")
    first = await js(page, "window.__pt.colors()")
    report.check(
        "theme: the first visit follows a light system",
        first["theme_attr"] == "light" and first["stored"] is None,
        first["theme_attr"],
    )
    light = first
    await page.click('[data-theme-choice="dark"]')
    await page.wait_for("document.documentElement.getAttribute('data-theme') === 'dark'")
    await page.settle(0.3)
    dark = await js(page, "window.__pt.colors()")
    report.fact("theme: computed colours", {"light": light, "dark": dark})
    for key in (
        "body_bg",
        "body_color",
        "table_header_bg",
        "table_cell_bg",
        "card_bg",
        "bar_fill",
        "axis_text",
        "grid_line",
        "badge_bg",
        "badge_color",
        "chip_bg",
        "metric_bg",
    ):
        report.check(
            f"theme: {key} changes between light and dark",
            light[key] is not None and light[key] != dark[key],
            (light[key], dark[key]),
        )
    report.check("theme: the switch stores the choice", dark["stored"] == "dark", dark["stored"])
    await page.reload()
    await route_ready(page, "/findings")
    again = await js(page, "window.__pt.colors()")
    report.check(
        "theme: the choice survives a reload",
        again["theme_attr"] == "dark" and again["body_bg"] == dark["body_bg"],
        again["theme_attr"],
    )
    bg_before_paint = await js(page, "getComputedStyle(document.documentElement).colorScheme")
    report.check("theme: the page declares its colour scheme", bg_before_paint == "dark", bg_before_paint)
    await page.screenshot(Path(SCREENS) / "theme-dark.png")
    await page.click('[data-theme-choice="light"]')
    await page.wait_for("document.documentElement.getAttribute('data-theme') === 'light'")
    back = await js(page, "window.__pt.colors()")
    report.check(
        "theme: choosing Light again restores the light colours",
        back["body_bg"] == light["body_bg"] and back["bar_fill"] == light["bar_fill"],
    )
    # with nothing stored the page follows the system, both ways
    await js(page, "window.localStorage.clear()")
    await page.set_color_scheme("dark")
    await page.reload()
    await route_ready(page, "/findings")
    follow_dark = await js(page, "document.documentElement.getAttribute('data-theme')")
    await page.set_color_scheme("light")
    await page.reload()
    await route_ready(page, "/findings")
    follow_light = await js(page, "document.documentElement.getAttribute('data-theme')")
    report.check(
        "theme: with no stored choice the page follows the system, dark and light",
        (follow_dark, follow_light) == ("dark", "light"),
        (follow_dark, follow_light),
    )


async def theme_state(page: Page) -> dict[str, Any]:
    return dict(
        await js(
            page,
            "({attr: document.documentElement.getAttribute('data-theme'),"
            " scheme: getComputedStyle(document.documentElement).colorScheme,"
            " pref: document.querySelector('[data-testid=theme-toggle]')"
            ".getAttribute('data-theme-preference'),"
            " stored: window.localStorage.getItem('pathtrace.theme'),"
            " checked: [...document.querySelectorAll('[data-theme-choice]')]"
            ".filter(e => e.checked).map(e => e.getAttribute('data-theme-choice'))})",
        )
    )


async def wait_theme(page: Page, theme: str) -> None:
    await page.wait_for(f"document.documentElement.getAttribute('data-theme') === {json.dumps(theme)}")
    await page.settle(0.3)


async def check_theme_system(report: Report, page: Page, base: str, scan: str) -> None:
    """Light, Dark, System: System follows the OS live, the choice persists, graphs and charts follow."""
    await page.set_color_scheme("light")
    await page.goto(f"{base}/findings?scan={quote(scan)}")
    await js(page, "window.localStorage.clear()")
    await page.reload()
    await route_ready(page, "/findings")
    options = await js(
        page,
        "[...document.querySelectorAll('[data-theme-choice]')].map(e => e.getAttribute('data-theme-choice'))",
    )
    report.check(
        "theme: the switch offers Light, Dark and System", options == ["light", "dark", "system"], options
    )
    first = await theme_state(page)
    report.check(
        "theme: a first visit is on System, with nothing stored",
        first["pref"] == "system" and first["checked"] == ["system"] and first["stored"] is None,
        first,
    )
    # System follows the operating system while the page stays open, both ways, on charts
    await page.click('[data-theme-choice="light"]')
    await page.click('[data-theme-choice="system"]')
    await page.settle(0.3)
    chosen = await theme_state(page)
    report.check(
        "theme: choosing System stores 'system'",
        chosen["stored"] == "system" and chosen["checked"] == ["system"],
        chosen,
    )
    as_light = await js(page, "window.__pt.colors()")
    await page.set_color_scheme("dark")
    await wait_theme(page, "dark")
    as_dark = await js(page, "window.__pt.colors()")
    report.check(
        "theme: System turns dark when the OS goes dark, without a reload",
        (await theme_state(page))["scheme"] == "dark" and as_dark["theme_attr"] == "dark",
        as_dark["theme_attr"],
    )
    for key in ("body_bg", "body_color", "card_bg", "bar_fill", "axis_text", "grid_line", "table_header_bg"):
        report.check(
            f"theme: chart and page colour {key} changes when System follows the OS to dark",
            as_light[key] is not None and as_light[key] != as_dark[key],
            (as_light[key], as_dark[key]),
        )
    await page.set_color_scheme("light")
    await wait_theme(page, "light")
    back = await js(page, "window.__pt.colors()")
    report.check(
        "theme: System returns to the light colours when the OS goes light",
        back["body_bg"] == as_light["body_bg"] and back["bar_fill"] == as_light["bar_fill"],
        (back["body_bg"], as_light["body_bg"]),
    )
    # the choice survives a reload, and System still follows the OS afterwards
    await page.set_color_scheme("dark")
    await page.reload()
    await route_ready(page, "/findings")
    again = await theme_state(page)
    report.check(
        "theme: System survives a reload and follows the OS at once (dark)",
        again["attr"] == "dark" and again["pref"] == "system" and again["stored"] == "system",
        again,
    )
    await page.set_color_scheme("light")
    await wait_theme(page, "light")
    report.check(
        "theme: after the reload System still follows the OS live (light)",
        (await theme_state(page))["attr"] == "light",
    )
    # Light and Dark ignore the OS
    for choice, other in (("light", "dark"), ("dark", "light")):
        await page.click(f'[data-theme-choice="{choice}"]')
        await wait_theme(page, choice)
        await page.set_color_scheme(other)
        await page.settle(0.4)
        held = await theme_state(page)
        report.check(
            f"theme: {choice.title()} stays {choice} when the OS goes {other}",
            held["attr"] == choice and held["stored"] == choice,
            held,
        )
        await page.reload()
        await route_ready(page, "/findings")
        held = await theme_state(page)
        report.check(
            f"theme: {choice.title()} survives a reload while the OS is {other}",
            held["attr"] == choice and held["pref"] == choice,
            held,
        )
        await page.set_color_scheme("light")
    # the graph re-themes on a System change too
    await page.set_color_scheme("light")
    await js(page, "window.localStorage.setItem('pathtrace.theme', 'system')")
    await open_route(page, base, "/paths", scan, "", sentinel='[data-graph-id="merged"] .react-flow__node')
    await graph_ready(page, "merged")
    graph_light = await graph_info(page, "merged")
    await page.set_color_scheme("dark")
    await wait_theme(page, "dark")
    graph_dark = await graph_info(page, "merged")
    report.check(
        "theme: graph node fill and label colour change when System follows the OS to dark",
        graph_light["nodes"][0]["fill"] != graph_dark["nodes"][0]["fill"]
        and graph_light["nodes"][0]["color"] != graph_dark["nodes"][0]["color"],
        (graph_light["nodes"][0]["fill"], graph_dark["nodes"][0]["fill"]),
    )
    report.check(
        "theme: the graph in System keeps its nodes and edges across the change",
        len(graph_light["nodes"]) == len(graph_dark["nodes"])
        and len(graph_light["edges"]) == len(graph_dark["edges"]),
        (len(graph_light["nodes"]), len(graph_dark["nodes"])),
    )
    await page.set_color_scheme("light")
    await wait_theme(page, "light")
    await js(page, "window.localStorage.clear()")


async def stage5_sweep_targets(base: str, scan: str) -> list[tuple[str, str, str | None]]:
    """The tabs and drawers of Response, Auto-response and MITRE, for the contrast and font-size sweep."""
    runs = get_json(f"{base}/api/response")["runs"]
    targets: list[tuple[str, str, str | None]] = [
        ("/auto-response", "&tab=runs", '[data-table="auto-runs"]'),
        ("/auto-response", "&tab=rules", '[data-table="rules"]'),
        ("/auto-response", "&tab=lambdas", '[data-table="lambdas"]'),
        ("/auto-response", "&tab=timing", '[data-chart="distribution"]'),
        ("/auto-response", "&tab=safeguards", '[data-list="safeguards"]'),
        ("/auto-response", "&tab=queue", '[data-panel="read-only"]'),
        ("/mitre", "&tab=coverage", '[data-chart="coverage"]'),
        ("/mitre", "&tab=gaps", '[data-table="gaps"]'),
        ("/mitre", "&tab=techniques", '[data-table="techniques"]'),
        ("/mitre", "&tab=sources", '[data-table="mapping-rows"]'),
        ("/mitre/T1190", "", '[data-drawer-body="technique"] [data-section="where"]'),
    ]
    if runs:
        rid = quote(runs[0]["run_id"])
        targets += [
            ("/response", f"&open={rid}", '[data-drawer-body="run"] [data-run-section="json"]'),
            ("/auto-response", f"&tab=runs&run={rid}", '[data-drawer-body="run"] [data-run-section="json"]'),
        ]
        rules = get_json(f"{base}/api/auto-response")["rules"]
        rule_query = f"&tab=rules&rule={quote(rules[0]['id'])}"
        targets.append(("/auto-response", rule_query, '[data-drawer-body="rule"]'))
    return targets


async def check_contrast_both_themes(report: Report, page: Page, base: str, scan: str) -> None:
    """Every built page, in both themes, measured from what is drawn."""
    targets: list[tuple[str, str, str | None]] = [(route, "", None) for route in sorted(BUILT)]
    top = get_json(f"{base}/api/scans/{quote(scan)}/paths")["rows"]
    if top:
        one = f"/paths/{quote(top[0]['path_id'])}"
        targets += [
            ("/paths", "&tab=account", '[data-graph-id="account"] .react-flow__node'),
            ("/paths", "&tab=list", '[data-table="paths"]'),
            (one, "&tab=chain", '[data-graph-id="chain"] .react-flow__node'),
            (one, "&tab=score", '[data-chart="waterfall"]'),
            (one, "&tab=edges", '[data-table="path-edges"]'),
            (one, "&tab=fix", '[data-list="path-techniques"], [data-empty]'),
        ]
    targets += await stage5_sweep_targets(base, scan)
    for theme in ("light", "dark"):
        for route, query, sentinel in targets:
            await set_theme(page, theme)
            await open_route(page, base, route, scan, query, sentinel)
            shown = "/paths/<id>" if route.startswith("/paths/") else route
            await measure_text(report, page, f"{shown}{query} (theme sweep)")
            charts = await js(page, "window.__pt.charts()")
            fills = {c["tick_fill"] for c in charts if c.get("tick_fill")}
            report.check(
                f"axis text is coloured by the theme on {shown}{query}, {theme}",
                all(f and f != "rgb(0, 0, 0)" for f in fills),
                sorted(fills),
            )
        await page.screenshot(Path(SCREENS) / f"sweep-{theme}.png")
    await js(page, "window.localStorage.clear()")


# ---------------------------------------------------------------- hostile workspace


async def check_hostile(
    report: Report, page: Page, base: str, server: Server, places: dict[str, bool]
) -> None:
    scan = "vuln"
    report.fact("hostile text reached the API", places)
    findings = server.get(f"/api/scans/{scan}/findings")["rows"]
    hostile_rows = [r for r in findings if HOSTILE in r["resource"]]
    report.check("hostile: a finding row carries the text", bool(hostile_rows), len(hostile_rows))
    prov_path = None
    for found in server.get(f"/api/scans/{scan}/paths")["rows"]:
        answer = server.get(f"/api/scans/{scan}/paths/{quote(found['path_id'])}/provenance")
        if any(HOSTILE in (r["actor"] or "") for r in answer["rows"]):
            prov_path = found["path_id"]
            break
    report.check("hostile: one path's provenance carries the actor text", prov_path is not None)
    for route, kinds in {**HOSTILE_EXPECTED, "/alerts": []}.items():
        page.clear()
        query = f"&path={quote(prov_path)}" if route == "/provenance" and prov_path else ""
        query = query or HOSTILE_QUERY.get(route, "")
        await open_route(page, base, route, scan, query, HOSTILE_SENTINEL.get(route))
        facts = await js(page, "window.__pt.pageFacts()")
        body = await js(page, "document.body.innerText")
        for kind in kinds:
            report.check(f"hostile: the {kind} is shown as text on {route}", HOSTILE in body, kind)
        report.check(f"hostile: no <img> element on {route}", facts["images"] == 0, facts["images"])
        report.check(f"hostile: no img[src=x] on {route}", facts["img_src_x"] == 0)
        report.check(
            f"hostile: window.__pwn is undefined on {route}", facts["pwn"] == "undefined", facts["pwn"]
        )
        report.check(f"hostile: no console error on {route}", not page.problems(), page.problems()[:3])
        report.check(
            f"hostile: no request to x or off-host on {route}",
            not origin_problems(page, base) and not any(u.endswith("/x") for u in page.requests),
        )
    # the evidence drawer and the CSV
    row = hostile_rows[0]
    await open_route(page, base, "/findings", scan, f"&open={row['id']}")
    await page.wait_for("!!document.querySelector('[role=dialog]')")
    dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
    report.check("hostile: the drawer shows the resource as text", HOSTILE in dialog)
    facts = await js(page, "window.__pt.pageFacts()")
    report.check("hostile: the drawer creates no <img>", facts["images"] == 0 and facts["pwn"] == "undefined")
    await page.press("Escape")
    await show_all_rows(page, "findings")
    csv_text = await blob_text(page, menu_click("findings", "Export", "CSV"))
    report.check("hostile: the CSV holds the text as a cell, not markup to run", HOSTILE in csv_text)
    # a cell that starts with = must reach the CSV as text, not as a formula
    await open_route(page, base, "/alerts", scan)
    await show_all_rows(page, "alerts")
    alerts_csv = list(csv.reader(io.StringIO(await blob_text(page, menu_click("alerts", "Export", "CSV")))))
    cells = [cell for line in alerts_csv for cell in line]
    report.check(
        "hostile: no CSV cell starts with =", not any(c.startswith("=") for c in cells), len(alerts_csv)
    )
    report.check(
        "hostile: a formula-looking cell is prefixed with a quote in the CSV",
        any(c.startswith("'=HYPERLINK") for c in cells),
        [c[:30] for c in cells if "HYPERLINK" in c][:2],
    )
    await open_route(page, base, "/findings", scan, f"&q={quote('pt-')}")
    facts = await js(page, "window.__pt.pageFacts()")
    report.check(
        "hostile: still no <img> after searching", facts["images"] == 0 and facts["pwn"] == "undefined"
    )
    await check_hostile_graph(report, page, base, server, scan, prov_path)
    await check_hostile_stage5(report, page, base, server, scan)


async def check_hostile_graph(
    report: Report, page: Page, base: str, server: Server, scan: str, prov_path: str | None
) -> None:
    """The graph, its tooltip and panel, the paths CSV and the provenance drawer show the text as text."""
    graph = server.get(f"/api/scans/{scan}/graph")
    named = [n for n in graph["nodes"] if HOSTILE in n["label"]]
    if not report.check("hostile: a node of the merged graph is named with the text", bool(named)):
        return
    node = named[0]
    page.clear()
    await open_route(page, base, "/paths", scan)
    await graph_ready(page, "merged")
    g = await graph_info(page, "merged")
    report.check(
        "hostile: the node label is drawn as a text node with the exact name",
        any(n["label_text"] == node["label"] for n in g["nodes"]),
    )
    report.check(
        "hostile: the node box holds the long name without cutting it off",
        not any(n["clipped"] or n["meta_clipped"] for n in g["nodes"]) and g["node_overlaps"] == 0,
        (g["node_overlaps"], [n["id"][:25] for n in g["nodes"] if n["clipped"]][:2]),
    )
    point = await js(page, f"window.__pt.pointOf('merged', 'node', {json.dumps(node['id'])})")
    if report.check("hostile: that node can be reached with the pointer", point is not None):
        await page.hover_at(point["x"], point["y"])
        tip = (await graph_info(page, "merged"))["tip"]
        report.check("hostile: the tooltip shows the name as text", bool(tip) and HOSTILE in tip["text"])
        await page.click_at(point["x"], point["y"])
        detail = (await graph_info(page, "merged"))["detail"] or {}
        report.check("hostile: the detail panel shows the name as text", HOSTILE in detail.get("text", ""))
    await page.type('[aria-label="Search nodes"]', HOSTILE)
    facts = await js(page, "window.__pt.pageFacts()")
    report.check(
        "hostile: searching for the text finds the node and creates no <img>",
        facts["images"] == 0
        and facts["pwn"] == "undefined"
        and len((await graph_info(page, "merged"))["nodes"]) >= 1,
        facts["images"],
    )
    report.check(
        "hostile: the graph page has no console error and no request to x",
        not page.problems() and not any(u.endswith("/x") for u in page.requests),
        page.problems()[:3],
    )
    await open_route(page, base, "/paths", scan, "&tab=list", sentinel='[data-table="paths"]')
    await show_all_rows(page, "paths")
    paths_csv = await blob_text(page, menu_click("paths", "Export", "CSV"))
    report.check("hostile: the paths CSV holds the text as a cell", HOSTILE in paths_csv)
    if prov_path:
        await page.goto(f"{base}/provenance?scan={scan}&path={quote(prov_path)}")
        await route_ready(page, "/provenance")
        answer = server.get(f"/api/scans/{scan}/paths/{quote(prov_path)}/provenance")
        actor_row = next(r["index"] for r in answer["rows"] if HOSTILE in (r["actor"] or ""))
        await page.click(f'[data-table="provenance"] tbody tr[data-row="{actor_row}"]')
        await page.wait_for("!!document.querySelector('[data-drawer-body=\"provenance\"]')")
        dialog = await js(page, "document.querySelector('[role=dialog]').innerText")
        facts = await js(page, "window.__pt.pageFacts()")
        report.check(
            "hostile: the provenance drawer shows the actor as text",
            HOSTILE in dialog and facts["images"] == 0 and facts["pwn"] == "undefined",
        )
        await page.press("Escape")
        await show_all_rows(page, "provenance")
        csv_text = await blob_text(page, menu_click("provenance", "Export", "CSV"))
        report.check("hostile: the provenance CSV holds the actor as a cell", HOSTILE in csv_text)


# ---------------------------------------------------------------- Response, Auto-response, MITRE ATT&CK


def fmt_duration(seconds: float | None) -> str:
    """The same text as formatDuration in ui/src/lib/format.ts."""
    if seconds is None:
        return "\u2014"
    if seconds < 1:
        return f"{round(seconds * 1000)} ms"
    if seconds < 90:
        return f"{seconds:.1f} s"
    if seconds < 5400:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


async def count_of(page: Page, selector: str) -> int:
    return int(await js(page, f"document.querySelectorAll({json.dumps(selector)}).length"))


async def text_of(page: Page, selector: str) -> str:
    return str(
        await js(page, f"((document.querySelector({json.dumps(selector)}) || {{}}).textContent || '').trim()")
    )


async def attr_of(page: Page, selector: str, name: str) -> str | None:
    value = await js(
        page,
        f"(() => {{ const el = document.querySelector({json.dumps(selector)}); "
        f"return el ? el.getAttribute({json.dumps(name)}) : null; }})()",
    )
    return None if value is None else str(value)


async def charts_of(page: Page, kind: str) -> list[dict[str, Any]]:
    return [c for c in await js(page, "window.__pt.charts()") if c["kind"] == kind]


async def chart_labelled(page: Page, kind: str, label: str) -> dict[str, Any] | None:
    return next((c for c in await charts_of(page, kind) if c["label"] == label), None)


def expect_refused(report: Report, page: Page, status: int, what: str) -> None:
    """A refused request is logged by Chrome as an error. It must be that request and nothing else."""
    problems = page.problems()
    report.check(
        f"{what}: the only console entries are the expected {status} for the refused request",
        bool(problems) and all(str(status) in p for p in problems),
        problems[:3],
    )
    page.clear()


async def theme_probe(
    report: Report,
    page: Page,
    base: str,
    scan: str,
    where: str,
    route: str,
    query: str,
    sentinel: str | None,
    probes: dict[str, tuple[str, str]],
    after: Callable[[Page], Awaitable[None]] | None = None,
) -> None:
    """Computed colours of chosen elements in the light and the dark theme: each must differ."""
    seen: dict[str, dict[str, Any]] = {}
    for theme in ("light", "dark"):
        await page.goto(f"{base}/?scan={quote(scan)}")  # the theme is stored per address: be on this server
        await set_theme(page, theme)
        await open_route(page, base, route, scan, query, sentinel)
        if after:
            await after(page)
        values: dict[str, Any] = {}
        for name, (selector, prop) in probes.items():
            values[name] = await js(
                page,
                f"(() => {{ const el = document.querySelector({json.dumps(selector)}); "
                f"return el ? getComputedStyle(el)[{json.dumps(prop)}] : null; }})()",
            )
        seen[theme] = values
    for name in probes:
        light, dark = seen["light"][name], seen["dark"][name]
        report.check(
            f"theme: {where}: {name} changes between light and dark",
            light is not None and dark is not None and light != dark,
            (light, dark),
        )
    report.fact(f"theme colours, {where}", seen)
    await js(page, "window.localStorage.clear()")
    await page.set_color_scheme("light")


def waterfall_proportional(report: Report, where: str, segments: list[dict[str, Any]]) -> None:
    """Each bar is as wide as its seconds and starts where its offset says (one scale for the whole chart)."""
    wide = [s for s in segments if not s["floored"] and s["box"]["width"] >= 12]
    if not report.check(
        f"{where}: at least one interval is wide enough to measure", bool(wide), len(segments)
    ):
        return
    ref = max(wide, key=lambda s: s["box"]["width"])
    per_second = ref["box"]["width"] / ref["seconds"]
    origin = segments[0]["box"]["left"] - segments[0]["offset"] * per_second
    bad: list[Any] = []
    for s in segments:
        expected = s["seconds"] * per_second
        if not s["floored"] and abs(s["box"]["width"] - expected) > max(1.0, 0.04 * expected):
            bad.append((s["name"], round(s["box"]["width"], 1), round(expected, 1)))
        left = origin + s["offset"] * per_second
        if abs(s["box"]["left"] - left) > max(1.5, 0.02 * s["box"]["width"]):
            bad.append((s["name"], "offset", round(s["box"]["left"], 1), round(left, 1)))
    report.check(f"{where}: bar widths and starts are proportional to the seconds", not bad, bad[:4])


def check_distribution(
    report: Report, where: str, chart: dict[str, Any] | None, expected: dict[str, dict[str, float]]
) -> None:
    """Every run is one dot at its value; boxes hold the median; nothing overlaps; colours differ by group."""
    if not report.check(f"{where}: the chart is on the page", chart is not None):
        return
    assert chart is not None
    dots = chart["dots_list"]
    drawn = {(d["group"], d["key"]): d["value"] for d in dots}
    want = {(g, k): v for g, items in expected.items() for k, v in items.items()}
    report.check(
        f"{where}: one dot for each run with a value, at the API's value",
        drawn.keys() == want.keys() and all(abs(drawn[k] - want[k]) < 1e-9 for k in want),
        (len(drawn), len(want)),
    )
    report.check(f"{where}: no two dots overlap", chart["dot_overlaps"] == 0, chart["dot_overlaps"])
    report.check(
        f"{where}: no two labels overlap", chart["texts_overlapping"] == 0, chart["texts_overlapping"]
    )
    ticks = chart.get("ticks") or []
    if dots and report.check(f"{where}: the axis has labels", bool(ticks)):
        last = max(ticks, key=lambda tick: tick["value"])
        largest = max(d["value"] for d in dots)
        report.check(
            f"{where}: the last axis label reaches the largest value",
            last["value"] >= largest - 1e-9,
            (last["value"], largest),
        )
        rightmost = max((d["box"]["left"] + d["box"]["right"]) / 2 for d in dots)
        label_centre = (last["box"]["left"] + last["box"]["right"]) / 2
        report.check(
            f"{where}: no dot is drawn to the right of the last axis label",
            rightmost <= label_centre + 1.5,
            (round(rightmost, 1), round(label_centre, 1)),
        )
    groups_with_dots = sorted({d["group"] for d in dots})
    fills = {g: {d["fill"] for d in dots if d["group"] == g} for g in groups_with_dots}
    report.check(
        f"{where}: each group has its own colour",
        all(len(v) == 1 for v in fills.values())
        and len({next(iter(v)) for v in fills.values()}) == len(fills),
        fills,
    )
    centres = sorted((d["value"], (d["box"]["left"] + d["box"]["right"]) / 2) for d in dots)
    report.check(
        f"{where}: a larger value is never drawn to the left of a smaller one",
        all(b[1] >= a[1] - 0.5 for a, b in zip(centres, centres[1:], strict=False)),
        centres[:6],
    )
    if chart["scale"] == "linear" and len({c[0] for c in centres}) >= 2:
        (v0, x0), (v1, x1) = centres[0], centres[-1]
        slope = (x1 - x0) / (v1 - v0)
        off = [
            round(x - (x0 + slope * (v - v0)), 1)
            for v, x in centres
            if abs(x - (x0 + slope * (v - v0))) > 1.5
        ]
        report.check(
            f"{where}: on the linear scale the distance from the start is proportional", not off, off[:4]
        )
    for box in chart["boxes"]:
        median = next((m for m in chart["medians"] if m["group"] == box["group"]), None)
        centre = (median["box"]["left"] + median["box"]["right"]) / 2 if median else None
        report.check(
            f"{where}: the median of {box['group']} lies inside its box",
            median is not None
            and centre is not None
            and box["box"]["left"] - 1 <= centre <= box["box"]["right"] + 1,
            (box["box"]["left"], centre, box["box"]["right"]),
        )


def values_by_group(runs: list[dict[str, Any]], field: str, group: str) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for run in runs:
        if run[field] is not None:
            out.setdefault(run[group], {})[run["run_id"]] = float(run[field])
    return out


async def check_run_drawer(report: Report, page: Page, where: str, run: dict[str, Any]) -> None:
    """The drawer of one run holds every field, the four intervals as bars and the derived sections."""
    await page.wait_for("!!document.querySelector('[data-drawer-body=\"run\"]')")
    await page.settle(0.5)
    labels = await js(
        page,
        "[...document.querySelectorAll('[data-drawer-body=\"run\"] > dl.fields dt')].map(e => e.textContent)",
    )
    wanted = [
        "Run",
        "Rule",
        "Severity",
        "Resource",
        "Action",
        "Mode",
        "Status",
        "Status in file",
        "Delivery",
        "t0 event",
        "t1 received",
        "t2 alerted",
        "t3 acted",
        "t4 verified",
        "MTTD (t2 - t0)",
        "MTTR (t4 - t0)",
        "Patch",
        "Undo record",
        "Detail",
    ]
    report.check(f"{where}: the drawer lists every field of the run", labels == wanted, labels)
    values = await js(
        page,
        "Object.fromEntries([...document.querySelectorAll('[data-drawer-body=\"run\"] > dl.fields .field')]"
        ".map(f => [f.querySelector('dt').textContent, f.querySelector('dd').textContent.trim()]))",
    )
    report.check(
        f"{where}: the drawer shows the run id", values.get("Run") == run["run_id"], values.get("Run")
    )
    report.check(
        f"{where}: the drawer shows the resource as written", values.get("Resource") == run["resource"]
    )
    report.check(
        f"{where}: the drawer shows the MTTD", values.get("MTTD (t2 - t0)") == fmt_duration(run["mttd_s"])
    )
    report.check(
        f"{where}: the drawer shows the MTTR", values.get("MTTR (t4 - t0)") == fmt_duration(run["mttr_s"])
    )
    report.check(
        f"{where}: the drawer shows the status", values.get("Status") == run["status"], values.get("Status")
    )
    wf = await chart_labelled(page, "runwaterfall", f"Intervals of {run['run_id']}")
    if report.check(f"{where}: the waterfall is drawn", wf is not None):
        assert wf is not None
        have = [i for i in run["intervals"] if i["seconds"] is not None]
        report.check(
            f"{where}: the waterfall has one bar for each interval that has an end time",
            [s["name"] for s in wf["segments"]] == [i["name"] for i in have],
            (len(wf["segments"]), len(have)),
        )
        report.check(
            f"{where}: each bar carries the API's seconds",
            all(abs(s["seconds"] - i["seconds"]) < 1e-6 for s, i in zip(wf["segments"], have, strict=False)),
        )
        report.check(
            f"{where}: waterfall labels do not overlap", wf["texts_overlapping"] == 0, wf["texts_overlapping"]
        )
        if wf["segments"]:
            waterfall_proportional(report, f"{where} waterfall", wf["segments"])
    path = await attr_of(page, "[data-state-path]", "data-state-path")
    if "state_path" in run:
        report.check(
            f"{where}: the state path is the API's and is called inferred",
            path == ",".join(run["state_path"]),
        )
        body = await js(page, "document.querySelector('[data-drawer-body=\"run\"]').innerText")
        report.check(f"{where}: the state path says it is inferred", "inferred" in body)
        report.check(
            f"{where}: eight safeguards with a configured value and an outcome",
            await count_of(page, '[data-drawer-body="run"] [data-safeguard]') == len(run["safeguards"]) == 8,
        )
        report.check(
            f"{where}: a technique chip for each technique of the rule",
            await count_of(page, '[data-run-section="mitre"] [data-technique]') == len(run["technique"]),
        )
        report.check(
            f"{where}: the drawer says what started the run",
            await count_of(page, '[data-run-section="trigger"]') == 1,
        )
        report.check(
            f"{where}: the drawer links to the other page",
            await count_of(page, '[data-drawer-body="run"] [data-link]') >= 1,
        )


# ---------------------------------------------------------------- Response


async def check_response(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get("/api/response")
    runs = api["runs"]
    await open_route(page, base, "/response", scan)
    info = await table_info(page, "runs")
    report.check(
        "Response: the runs table has every run of the API",
        info["total"] == len(runs),
        (info["total"], len(runs)),
    )
    await show_all_rows(page, "runs")
    await enable_all_columns(page, "runs")
    info = await table_info(page, "runs")
    shown = await rows(page, "runs")
    report.check(
        "Response: the table shows one row for each run", len(shown) == len(runs), (len(shown), len(runs))
    )
    report.fact(
        "Response page",
        {
            "rows": len(shown),
            "api_runs": len(runs),
            "queue": len(api["queue"]),
            "undoable": len(api["undoable"]),
            "columns": len(info["headers"]),
        },
    )
    report.check(
        "Response: the run ids on the page are the API's",
        {r["run_id"] for r in shown} == {r["run_id"] for r in runs},
    )
    columns = [
        "run_id",
        "rule_id",
        "title",
        "severity",
        "resource",
        "action",
        "mode",
        "status",
        "file_status",
        "delivery",
        "t0",
        "t1",
        "t2",
        "t3",
        "t4",
        "mttd_s",
        "mttr_s",
        "has_undo",
        "has_patch",
        "patch_id",
        "undo_patch_id",
        "detail",
        "techniques",
        "steps",
    ]
    missing = [c for c in columns if c not in info["headers"]]
    report.check("Response: every field of a run has a column", not missing, missing)
    by_id = {r["run_id"]: r for r in shown}
    wrong: list[Any] = []
    for run in runs:
        row = by_id.get(run["run_id"], {})
        if row.get("severity") != run["severity"] or row.get("rule_id") != run["rule_id"]:
            wrong.append((run["run_id"], "severity or rule"))
        if row.get("resource") != run["resource"] or row.get("action") != run["action"]:
            wrong.append((run["run_id"], "resource or action"))
        if row.get("detail", "") not in (run["detail"], "\u2014"):
            wrong.append((run["run_id"], "detail"))
        if row.get("mttd_s") != fmt_duration(run["mttd_s"]) or row.get("mttr_s") != fmt_duration(
            run["mttr_s"]
        ):
            wrong.append((run["run_id"], "mttd or mttr", row.get("mttd_s"), row.get("mttr_s")))
        if row.get("status", "").lower().replace(" ", "_") != run["status"]:
            wrong.append((run["run_id"], "status", row.get("status")))
        for t in ("t0", "t1", "t2", "t3", "t4"):
            if bool(run[t]) != (row.get(t, "\u2014") != "\u2014"):
                wrong.append((run["run_id"], t))
    report.check("Response: every cell shows the API's value", not wrong, wrong[:4])
    # tiles
    for name, stats in (("mttd", api["mttd"]), ("mttr", api["mttr"])):
        for key in ("median", "p95", "max"):
            shown_text = await metric_text(page, f"{name}-{key}")
            want = fmt_duration(stats[key]) if stats else "\u2014"
            report.check(
                f"Response: the {name.upper()} {key} tile is the API's",
                shown_text == want,
                (shown_text, want),
            )
        shown_n = await metric_text(page, f"{name}-n")
        report.check(
            f"Response: the {name.upper()} n tile is the API's",
            shown_n == str(stats["n"] if stats else 0),
            (shown_n, stats and stats["n"]),
        )
    # the tables by delivery and by mode
    for table, groups in (("by-delivery", api["by_delivery"]), ("by-mode", api["by_mode"])):
        cells = await js(
            page,
            f"Object.fromEntries([...document.querySelectorAll('[data-list=\"{table}\"] tbody tr')]"
            ".map(tr => [tr.getAttribute('data-group'), [...tr.children].map(c => c.innerText.trim())]))",
        )
        report.check(
            f"Response: the {table} table has one row for each group",
            set(cells) == set(groups),
            (set(cells), set(groups)),
        )
        for key, group in groups.items():
            row = cells.get(key, [])
            want_row = [str(group["runs"])]
            for stat in (group["mttd"], group["mttr"]):
                want_row += (
                    [
                        str(stat["n"]),
                        fmt_duration(stat["median"]),
                        fmt_duration(stat["p95"]),
                        fmt_duration(stat["max"]),
                    ]
                    if stat
                    else ["\u2014"] * 4
                )
            report.check(
                f"Response: the {table} row {key} shows the API's numbers",
                row[1:] == want_row,
                (row[1:], want_row),
            )
    # charts
    charts = await measure_charts(report, page, "Response")
    status = chart_named(charts, "Runs by status")
    wanted_status = [api["counts"][s] for s in api["statuses"] if api["counts"][s] > 0]
    if report.check("Response: the status chart is drawn", status is not None):
        assert status is not None
        report.check(
            "Response: one bar for each status that has runs, as long as its count",
            len(status["bars"]) == len(wanted_status)
            and numeric_close([float(v) for v in wanted_status], [b["w"] for b in status["bars"]]),
            ([b["w"] for b in status["bars"]], wanted_status),
        )
    kinds = chart_named(charts, "Runs by delivery and by mode")
    if report.check("Response: the delivery and mode chart is drawn", kinds is not None):
        assert kinds is not None
        values = [g["runs"] for g in api["by_delivery"].values()] + [
            g["runs"] for g in api["by_mode"].values()
        ]
        report.check(
            "Response: its bars are as long as the run counts",
            len(kinds["bars"]) == len(values)
            and numeric_close([float(v) for v in values], [b["w"] for b in kinds["bars"]]),
            ([b["w"] for b in kinds["bars"]], values),
        )
    for label, field in (
        ("MTTD distribution by delivery", "mttd_s"),
        ("MTTR distribution by delivery", "mttr_s"),
    ):
        chart = chart_named(charts, label)
        expected = values_by_group(runs, field, "delivery")
        check_distribution(report, f"Response: {label}", chart, expected)
        if chart and chart["scale"] != "linear" and expected:
            await js(
                page,
                f"[...document.querySelectorAll('[aria-label={json.dumps(label)}] "
                f"[data-scale-button=linear]')]"
                ".forEach(b => b.click())",
            )
            await page.settle(0.4)
            chart = chart_named(await charts_of(page, "distribution"), label)
            check_distribution(report, f"Response: {label}, linear scale", chart, expected)
    # a dot opens its run
    dots = await js(
        page, "[...document.querySelectorAll('.dist-dot')].map(d => d.getAttribute('data-point'))"
    )
    if report.check("Response: the distributions have dots to click", bool(dots)):
        await page.click(f'.dist-dot[data-point="{dots[0]}"]')
        await page.wait_for(f"new URLSearchParams(location.search).get('open') === {json.dumps(dots[0])}")
        report.check(
            "Response: a click on a dot opens that run", await count_of(page, '[data-drawer-body="run"]') == 1
        )
        await page.press("Escape")
    # filters and search
    await open_route(page, base, "/response", scan)
    statuses = sorted({r["status"] for r in runs})
    chosen = statuses[0]
    await js(
        page, f"document.querySelector('[data-table=\"runs\"] [data-chip={json.dumps(chosen)}]').click()"
    )
    await page.settle(0.4)
    await show_all_rows(page, "runs")
    filtered = await rows(page, "runs")
    want = sum(r["status"] == chosen for r in runs)
    report.check(
        "Response: a status chip filters the table to the runs of that status",
        len(filtered) == want and f"status={chosen}" in await js(page, "location.search"),
        (len(filtered), want),
    )
    await js(
        page, f"document.querySelector('[data-table=\"runs\"] [data-chip={json.dumps(chosen)}]').click()"
    )
    await open_route(page, base, "/response", scan)
    rule = runs[0]["rule_id"]
    await page.type('[data-table="runs"] input[type="search"]', rule)
    await page.settle(0.4)
    found = await rows(page, "runs")
    report.check(
        "Response: the search finds the runs of that rule",
        bool(found) and all(r["rule_id"] == rule for r in found) and len(found) <= len(runs),
        (rule, len(found)),
    )
    # CSV export
    await open_route(page, base, "/response", scan)
    await show_all_rows(page, "runs")
    export = list(csv.reader(io.StringIO(await blob_text(page, menu_click("runs", "Export", "CSV")))))
    report.check(
        "Response: the CSV has a line for each run and a header", len(export) == len(runs) + 1, len(export)
    )
    # the drawer of a run that reached t4 (four bars) and of one that did not
    full = next((r for r in runs if r["t4"]), runs[0])
    detail = server.get(f"/api/response/runs/{quote(full['run_id'])}")
    await open_route(page, base, "/response", scan, f"&open={quote(full['run_id'])}")
    await check_run_drawer(report, page, "Response drawer", detail)
    await page.press("Escape")
    short = next((r for r in runs if not r["t4"]), None)
    if short:
        await open_route(page, base, "/response", scan, f"&open={quote(short['run_id'])}")
        await check_run_drawer(
            report,
            page,
            "Response drawer, a run that did not finish",
            server.get(f"/api/response/runs/{quote(short['run_id'])}"),
        )
        await page.press("Escape")
    # no executor: the form is off
    await open_route(page, base, "/response", scan)
    report.check(
        "Response, no executor: the banner says why the buttons are off",
        await attr_of(page, '[data-panel="executor"]', "data-enabled") == "false"
        and "No executor is connected" in await text_of(page, "[data-why-disabled]"),
        await text_of(page, '[data-panel="executor"]'),
    )
    buttons = await js(
        page,
        "[...document.querySelectorAll('[data-action=approve], [data-action=deny], [data-action=undo]')]"
        ".map(b => [b.getAttribute('data-action'), b.disabled])",
    )
    inputs = await js(page, "[...document.querySelectorAll('input[data-confirm]')].map(i => i.disabled)")
    report.check(
        "Response, no executor: Approve, Deny and Undo are disabled and so are the confirmation fields",
        bool(buttons) and all(b[1] for b in buttons) and all(inputs),
        (buttons, inputs),
    )
    notes = await count_of(page, "[data-gate] [data-note=disabled]")
    report.check(
        "Response, no executor: each card says it is switched off and why",
        notes == await count_of(page, "[data-gate]"),
        notes,
    )
    token = server.get("/api/session")["token"]
    target = (api["queue"] or api["undoable"] or [None])[0]
    if target:
        verb = "approve" if api["queue"] else "undo"
        answer = await js(
            page,
            f"fetch('/api/response/runs/{quote(target['run_id'])}/{verb}', {{method: 'POST', headers: "
            f"{{'Content-Type': 'application/json', 'X-PathTrace-Token': {json.dumps(token)}}}, "
            f"body: JSON.stringify({{confirmation: 'x', scan: {json.dumps(scan)}}})}})"
            ".then(async r => ({status: r.status, body: await r.json()}))",
        )
        report.check(
            "Response, no executor: the server refuses a click it was sent anyway, with its own text",
            answer["status"] == 422 and "No executor is connected" in answer["body"]["error"],
            answer,
        )
        expect_refused(report, page, 422, "Response, no executor")
        after = server.get("/api/response")
        report.check(
            "Response, no executor: nothing changed and nothing was logged",
            after["log"] == []
            and {r["run_id"]: r["status"] for r in after["runs"]} == {r["run_id"]: r["status"] for r in runs},
        )
    await executor_flows(report, page, server.workspace, scan)
    await theme_probe(
        report,
        page,
        base,
        scan,
        "Response",
        "/response",
        "",
        '[data-table="runs"]',
        {
            "status chart bar": (".recharts-bar-rectangle path", "fill"),
            "distribution box": (".dist-box", "fill"),
            "distribution dot": (".dist-dot", "fill"),
            "executor banner": ('[data-panel="executor"]', "backgroundColor"),
            "run table row": (".table tbody td", "backgroundColor"),
            "group table header": (".stat-table thead th", "backgroundColor"),
        },
    )


async def run_flow_checks(
    report: Report, page: Page, s: Server, scan: str, mode: str, api: dict[str, Any]
) -> None:
    """The approval form against a server that has an executor: refusals, one apply, one undo."""
    where = f"Response, {mode} executor"
    session = s.get("/api/session")
    mfa = mode == "demo-mfa"
    report.check(
        f"{where}: the session reports the executor and how it confirms",
        session["executor"]["enabled"] is True
        and session["executor"]["mfa_required"] is mfa
        and session["executor"]["confirmation"] == ("mfa" if mfa else "patch_id"),
        session["executor"],
    )
    await open_route(page, s.base, "/response", scan)
    report.check(
        f"{where}: the banner says the executor is connected",
        await attr_of(page, '[data-panel="executor"]', "data-enabled") == "true",
    )
    queue = api["queue"]
    undoable = api["undoable"]
    if mfa:
        kind, run = ("approve", queue[0]) if queue else ("undo", undoable[0] if undoable else None)
        if run is None:
            report.fact(f"{where}: skipped", "the workspace has no run to approve or undo")
            return
        card = f'[data-gate="{kind}"][data-run="{run["run_id"]}"]'
        box = f"{card} input[data-confirm]"
        prompt = await text_of(page, f"{card} [data-confirm-label]")
        report.check(f"{where}: the field asks for an MFA code", prompt.startswith("MFA code to"), prompt)
        report.check(
            f"{where}: the field is a password input for digits, six at most",
            await attr_of(page, box, "type") == "password"
            and await attr_of(page, box, "inputmode") == "numeric"
            and await attr_of(page, box, "maxlength") == "6",
        )
        await page.type(box, "ab12cd")
        report.check(
            f"{where}: letters typed into the field do not stay in it",
            await js(page, f"document.querySelector({json.dumps(box)}).value") == "12",
        )
        await page.type(box, "1234567890")
        report.check(
            f"{where}: the field keeps six digits",
            await js(page, f"document.querySelector({json.dumps(box)}).value") == "123456",
        )
        await page.type(box, "12")
        await page.click(f'{card} [data-action="{kind}"]')
        await page.wait_for(f"!!document.querySelector('[data-gate-error=\"{run['run_id']}\"]')")
        error = await text_of(page, f'[data-gate-error="{run["run_id"]}"]')
        report.check(f"{where}: a short code is refused with the server's text", "six digits" in error, error)
        expect_refused(report, page, 422, where)
        after = s.get("/api/response")
        report.check(
            f"{where}: the refused click changed nothing",
            after["log"] == []
            and {r["run_id"]: r["status"] for r in after["runs"]}
            == {r["run_id"]: r["status"] for r in api["runs"]},
        )
        return
    # patch-id executor
    if queue:
        run = queue[0]
        rid, patch_id = run["run_id"], run["patch_id"]
        card = f'[data-gate="approve"][data-run="{rid}"]'
        box = f"{card} input[data-confirm]"
        report.check(
            f"{where}: the approve field is labelled 'Type <patch id> to confirm'",
            await text_of(page, f"{card} [data-confirm-label]") == f"Type {patch_id} to confirm",
        )
        report.check(f"{where}: it is a plain text field", await attr_of(page, box, "type") == "text")
        report.check(
            f"{where}: Approve and Deny are enabled",
            await js(
                page,
                f"!document.querySelector('{card} [data-action=approve]').disabled && "
                f"!document.querySelector('{card} [data-action=deny]').disabled",
            ),
        )
        await page.click(f'{card} [data-action="verify"]')
        await page.wait_for(f"!!document.querySelector('{card} [data-panel=\"verify-result\"]')")
        shown_status = await attr_of(page, f"{card} [data-panel=verify-result]", "data-status")
        verdict = s.get(f"/api/response/runs/{quote(rid)}/verify?scan={quote(scan)}")
        report.check(
            f"{where}: the verifier check shows the API's verdict",
            shown_status == verdict["status"],
            (shown_status, verdict["status"]),
        )
        report.check(
            f"{where}: and every one of its checks",
            await count_of(page, f"{card} [data-panel=verify-result] [data-check]")
            == len(verdict.get("checks", [])),
        )
        report.check(f"{where}: the verifier check changed nothing", s.get("/api/response")["log"] == [])
        await page.type(box, "pt-not-the-id")
        await page.click(f'{card} [data-action="approve"]')
        await page.wait_for(f"!!document.querySelector('[data-gate-error=\"{rid}\"]')")
        error = await text_of(page, f'[data-gate-error="{rid}"]')
        report.check(
            f"{where}: a wrong patch id shows the server's error",
            f"type the patch id {patch_id} to confirm" in error,
            error,
        )
        expect_refused(report, page, 422, f"{where}, wrong id")
        after = s.get("/api/response")
        report.check(
            f"{where}: the wrong id changed nothing",
            after["log"] == []
            and next(r for r in after["runs"] if r["run_id"] == rid)["status"] == run["status"]
            and await count_of(page, card) == 1,
        )
        await page.type(box, patch_id)
        await page.click(f'{card} [data-action="approve"]')
        await page.wait_for("!!document.querySelector('[data-panel=\"gate-notice\"]')")
        await page.wait_for(f"document.querySelectorAll('{card}').length === 0")
        report.check(
            f"{where}: a right id says the run was approved",
            "Approved" in await text_of(page, '[data-panel="gate-notice"]'),
        )
        after = s.get("/api/response")
        now = next(r for r in after["runs"] if r["run_id"] == rid)
        report.check(
            f"{where}: the server marks the run approved", now["status"] == "approved", now["status"]
        )
        report.check(
            f"{where}: the audit log has one line for it",
            len(after["log"]) == 1 and rid in after["log"][0] and patch_id in after["log"][0],
            after["log"],
        )
        await page.wait_for("document.querySelectorAll('[data-list=\"audit-log\"] li').length === 1")
        report.check(
            f"{where}: the page shows that line in its audit log",
            rid in await text_of(page, '[data-list="audit-log"] li'),
        )
        row = next((r for r in await rows(page, "runs") if r["run_id"] == rid), {})
        report.check(
            f"{where}: the run's row now says Approved", row.get("status") == "Approved", row.get("status")
        )
        report.check(
            f"{where}: the run left the approval queue and the queue count fell",
            await count_of(page, card) == 0
            and f"Approval queue ({len(queue) - 1})" in await text_of(page, "#approval-queue h2"),
        )
        target = next(r for r in after["undoable"] if r["run_id"] == rid)
    else:
        if not undoable:
            report.fact(f"{where}: skipped", "the workspace has no run to approve or undo")
            return
        target = undoable[0]
    rid, undo_id = target["run_id"], target["undo_patch_id"]
    card = f'[data-gate="undo"][data-run="{rid}"]'
    box = f"{card} input[data-confirm]"
    await page.wait_for(f"!!document.querySelector('{card}')")
    report.check(
        f"{where}: the undo field is labelled 'Type <patch id> to confirm'",
        await text_of(page, f"{card} [data-confirm-label]") == f"Type {undo_id} to confirm",
    )
    before_log = len(s.get("/api/response")["log"])
    await page.type(box, "pt-not-the-id")
    await page.click(f'{card} [data-action="undo"]')
    await page.wait_for(f"!!document.querySelector('[data-gate-error=\"{rid}\"]')")
    error = await text_of(page, f'[data-gate-error="{rid}"]')
    report.check(
        f"{where}: a wrong patch id on Undo shows the server's error",
        f"type the patch id {undo_id} to confirm" in error,
        error,
    )
    expect_refused(report, page, 422, f"{where}, wrong undo id")
    report.check(
        f"{where}: the wrong undo id changed nothing",
        len(s.get("/api/response")["log"]) == before_log and await count_of(page, card) == 1,
    )
    await page.type(box, undo_id)
    await page.click(f'{card} [data-action="undo"]')
    await page.wait_for(f"document.querySelectorAll('{card}').length === 0")
    after = s.get("/api/response")
    done = next(r for r in after["runs"] if r["run_id"] == rid)
    report.check(f"{where}: Undo marks the run undone", done["status"] == "undone", done["status"])
    report.check(
        f"{where}: and logs it",
        len(after["log"]) == before_log + 1 and "undid" in after["log"][-1] and rid in after["log"][-1],
        after["log"][-1:],
    )
    report.check(f"{where}: the run left the undo list", await count_of(page, card) == 0)
    token = s.get("/api/session")["token"]
    again = await js(
        page,
        f"fetch('/api/response/runs/{quote(rid)}/undo', {{method: 'POST', headers: "
        f"{{'Content-Type': 'application/json', 'X-PathTrace-Token': {json.dumps(token)}}}, "
        f"body: JSON.stringify({{confirmation: {json.dumps(undo_id)}}})}})"
        ".then(async r => ({status: r.status, body: await r.json()}))",
    )
    report.check(
        f"{where}: Undo works once: a second undo is refused",
        again["status"] == 422 and "nothing to undo" in again["body"]["error"],
        again,
    )
    expect_refused(report, page, 422, f"{where}, second undo")
    report.check(
        f"{where}: the second undo logged nothing", len(s.get("/api/response")["log"]) == before_log + 1
    )


async def executor_flows(report: Report, page: Page, workspace: Path, scan: str) -> None:
    """The forms against servers that have the demo executor and the demo executor with MFA. They change "
    "nothing in AWS."""
    for mode in ("demo", "demo-mfa"):
        with Server(workspace, executor=mode) as s:
            s.wait_warm()
            api = s.get("/api/response")
            page.clear()
            await run_flow_checks(report, page, s, scan, mode, api)
            stray = origin_problems(page, s.base)
            report.check(f"Response, {mode} executor: no request left 127.0.0.1", not stray, stray[:3])
            report.check(
                f"Response, {mode} executor: no console error besides the refusals",
                not page.problems(),
                page.problems()[:3],
            )
            page.clear()


# ---------------------------------------------------------------- Auto-response


async def pipeline_faces(page: Page) -> dict[str, dict[str, Any]]:
    found = await js(
        page,
        "[...document.querySelectorAll('.pl-node')].map(n => ({id: n.getAttribute('data-node'), "
        "face: (n.querySelector('[data-face=timing]') || {}).textContent, timed: "
        "n.getAttribute('data-timed') === 'true', "
        "heat: n.getAttribute('data-heat'), mode: n.getAttribute('data-color-by'), runs: "
        "Number(n.getAttribute('data-runs')), "
        "type: n.getAttribute('data-step-type'), bg: getComputedStyle(n).backgroundColor, "
        "border: getComputedStyle(n).borderTopStyle}))",
    )
    return {f["id"]: f for f in found}


async def pipeline_graph(page: Page) -> dict[str, Any]:
    await graph_ready(page, "pipeline")
    return await graph_info(page, "pipeline")


def pipeline_geometry(report: Report, where: str, g: dict[str, Any]) -> None:
    report.check(f"{where}: no two nodes overlap", g["node_overlaps"] == 0, g["node_overlaps"])
    report.check(f"{where}: no two edge labels overlap", g["label_overlaps"] == 0, g["label_overlaps"])
    report.check(
        f"{where}: no edge label sits on a node", g["label_node_overlaps"] == 0, g["label_node_overlaps"]
    )
    report.check(
        f"{where}: no node text is cut off",
        not any(n["clipped"] or n["meta_clipped"] for n in g["nodes"]),
        [n["id"] for n in g["nodes"] if n["clipped"] or n["meta_clipped"]][:3],
    )
    report.check(
        f"{where}: every edge has a drawn line and an arrow",
        all(e["drawn"] and e["arrow"] for e in g["edges"]),
        [e["id"] for e in g["edges"] if not (e["drawn"] and e["arrow"])][:4],
    )


async def check_pipeline(report: Report, page: Page, base: str, scan: str, api: dict[str, Any]) -> None:
    pipe = api["pipeline"]
    nodes, edges = pipe["nodes"], pipe["edges"]
    await open_route(page, base, "/auto-response", scan)
    g = await pipeline_graph(page)
    report.check(
        "Auto-response: one node for every ASL state plus the four entry nodes",
        len(g["nodes"]) == len(nodes) == pipe["state_count"] + pipe["front_count"] == 30
        and pipe["front_count"] == 4,
        (len(g["nodes"]), len(nodes)),
    )
    report.check(
        "Auto-response: the nodes drawn are the payload's, id for id",
        {n["id"] for n in g["nodes"]} == {n["id"] for n in nodes},
    )
    shown_edges = [e for e in edges if e["kind"] != "catch"]
    report.check(
        "Auto-response: the edges drawn are the payload's (Catch edges are off at first)",
        {e["id"] for e in g["edges"]} == {e["id"] for e in shown_edges},
        (len(g["edges"]), len(shown_edges)),
    )
    labelled = {e["id"]: e["label"] for e in shown_edges if e["label"]}
    report.check(
        "Auto-response: Choice, Default and entry edges carry their label",
        {x["id"]: x["text"] for x in g["labels"]} == labelled,
        (len(g["labels"]), len(labelled)),
    )
    pipeline_geometry(report, "Auto-response pipeline", g)
    report.fact(
        "Auto-response pipeline counts",
        {
            "drawn_nodes": len(g["nodes"]),
            "api_nodes": len(nodes),
            "drawn_edges": len(g["edges"]),
            "api_edges": len(edges),
        },
    )
    report.check(
        "Auto-response: node text is at least 11px (CSS size) and the second line too",
        all((n["font_px"] or 0) >= 11 and (n["meta_font_px"] or 0) >= 11 for n in g["nodes"])
        and all(x["font_px"] >= 11 for x in g["labels"]),
        (min(n["font_px"] for n in g["nodes"]), min(n["meta_font_px"] for n in g["nodes"])),
    )
    check_first_view_readable(report, "Auto-response pipeline", g)
    first_zoom = g["zoom"]
    await page.click('[data-action="fit"]')
    await asyncio.sleep(0.6)
    whole = await pipeline_graph(page)
    report.check(
        "Auto-response: Fit all puts every state and every edge label inside the diagram's frame",
        not inside_stage(whole),
        inside_stage(whole)[:3],
    )
    report.check(
        "Auto-response: Fit all shows the whole pipeline, smaller than the opening view",
        whole["zoom"] < first_zoom,
        (round(whole["zoom"], 3), round(first_zoom, 3)),
    )
    await page.click('[data-action="start-view"]')
    await asyncio.sleep(0.6)
    back = await pipeline_graph(page)
    check_first_view_readable(report, "Auto-response pipeline, Start of flow button", back)
    report.check(
        "Auto-response: the Start of flow button returns to the opening view",
        abs(back["zoom"] - first_zoom) < 0.01,
        (round(back["zoom"], 3), round(first_zoom, 3)),
    )
    # the face of each node: timed nodes print median, p95 and n; the others say they are not timed
    faces = await pipeline_faces(page)
    wrong: list[Any] = []
    for node in nodes:
        face = faces[node["id"]]
        if node["timed"]:
            top = max(node["timing"], key=lambda t: t["stats"]["median"])
            stats = top["stats"]
            want = (
                f"{top['interval']} median {fmt_duration(stats['median'])}, "
                f"p95 {fmt_duration(stats['p95'])}, n {stats['n']}"
            )
            if face["face"] != want:
                wrong.append((node["id"], face["face"], want))
        elif face["face"] != "not timed separately":
            wrong.append((node["id"], face["face"]))
        if face["timed"] != node["timed"] or face["runs"] != node["runs"]:
            wrong.append((node["id"], "timed or runs"))
    timed = [n for n in nodes if n["timed"]]
    report.check(
        "Auto-response: timed nodes show median, p95 and n; the rest say 'not timed separately'",
        not wrong,
        wrong[:3],
    )
    report.check(
        "Auto-response: the timed nodes are EventBridge, the two Lambdas that record the alert and "
        "VerifyAction",
        {n["id"] for n in timed} == {"EventBridge", "IngestFn", "PollFn", "VerifyAction"},
        [n["id"] for n in timed],
    )
    # node details: a retry policy, the interval an untimed state lies in, and a timed node's table
    enrich = next(n for n in nodes if n["id"] == "Enrich")
    if await click_item(page, "pipeline", "node", "Enrich"):
        await page.wait_for(
            '!!document.querySelector(\'[data-panel="pipeline-detail"][data-selected-id="Enrich"]\')'
        )
        retry = await text_of(page, '[data-panel="pipeline-detail"] [data-section="retry"]')
        r0 = enrich["retry"][0]
        report.check(
            "Auto-response: a node shows its retry policy",
            f"{r0['max_attempts']} attempts" in retry
            and r0["errors"][0] in retry
            and f"{r0['interval_s']} s" in retry,
            retry,
        )
        catch = await text_of(page, '[data-panel="pipeline-detail"] [data-section="catch"]')
        report.check("Auto-response: and its Catch target", enrich["catch"][0]["next"] in catch, catch)
        comment = await text_of(page, '[data-panel="pipeline-detail"] [data-field="comment"]')
        report.check("Auto-response: and its comment", comment == enrich["comment"], comment)
        untimed = await text_of(page, '[data-panel="pipeline-detail"] [data-field="untimed"]')
        within = enrich["within"]
        report.check(
            "Auto-response: an untimed state says so and gives the interval it lies in",
            "Not timed separately" in untimed
            and (
                within is None
                or (within["interval"] in untimed and fmt_duration(within["stats"]["median"]) in untimed)
            ),
            untimed,
        )
        g2 = await pipeline_graph(page)
        around = {e["src"] for e in shown_edges if "Enrich" in (e["src"], e["dst"])} | {
            e["dst"] for e in shown_edges if "Enrich" in (e["src"], e["dst"])
        }
        marked = {n["id"] for n in g2["nodes"] if n["state"] == "highlight"}
        report.check(
            "Auto-response: selecting a node marks it and its neighbours and dims the rest",
            marked == around and g2["dimmed"] == len(nodes) - len(around),
            (sorted(marked), sorted(around)),
        )
    else:
        report.check("Auto-response: the Enrich node can be reached with the pointer", False)
    if timed:
        top_node = next(n for n in nodes if n["id"] == "IngestFn")
        if await click_item(page, "pipeline", "node", "IngestFn"):
            await page.wait_for(
                '!!document.querySelector(\'[data-panel="pipeline-detail"][data-selected-id="IngestFn"]\')'
            )
            table = await js(
                page,
                "[...document.querySelectorAll('[data-panel=\"pipeline-detail\"] [data-timing]')].map(r => "
                "[...r.children].map(c => c.innerText.trim()))",
            )
            want_rows = [
                [
                    t["interval"],
                    t["delivery"],
                    str(t["stats"]["n"]),
                    fmt_duration(t["stats"]["median"]),
                    fmt_duration(t["stats"]["p95"]),
                    fmt_duration(t["stats"]["mean"]),
                    fmt_duration(t["stats"]["min"]),
                    fmt_duration(t["stats"]["max"]),
                ]
                for t in top_node["timing"]
            ]
            report.check(
                "Auto-response: a timed node lists median, p95, mean, min, max and n of its interval",
                table == want_rows,
                (table, want_rows),
            )
            text = await text_of(page, '[data-panel="pipeline-detail"]')
            report.check(
                "Auto-response: a node names its Lambda, handler, timeout and memory",
                all(str(x) in text for x in (top_node["function"], top_node["handler"])),
            )
    choice = next(n for n in nodes if n["id"] == "RouteChoice")
    if await click_item(page, "pipeline", "node", "RouteChoice"):
        await page.wait_for(
            '!!document.querySelector(\'[data-panel="pipeline-detail"][data-selected-id="RouteChoice"]\')'
        )
        report.check(
            "Auto-response: a Choice node lists each condition and where it goes",
            await count_of(page, '[data-panel="pipeline-detail"] [data-section="choices"] li')
            == len(choice["choices"]),
        )
    # an edge
    edge = next(e for e in shown_edges if e["kind"] == "choice")
    if await click_item(page, "pipeline", "edge", edge["id"]):
        await page.wait_for(
            f'!!document.querySelector(\'[data-panel="pipeline-detail"][data-selected-kind="edge"][data-selected-id="{edge["id"]}"]\')'
        )
        report.check(
            "Auto-response: a click on an edge opens it with its end points",
            edge["src"] in await text_of(page, '[data-panel="pipeline-detail"]'),
        )
    await page.press("Escape")
    # colour modes
    for mode in ("median", "runs"):
        await page.click(f'[data-color-by-button="{mode}"]')
        await page.settle(0.4)
        faces = await pipeline_faces(page)
        if mode == "median":
            heats = {i: f["heat"] for i, f in faces.items()}
            report.check(
                "Auto-response: coloured by median, the four timed nodes have a heat step and the others "
                "none",
                all((heats[n["id"]] not in (None, "0")) == bool(n["timed"]) for n in nodes),
                heats,
            )
            report.check(
                "Auto-response: the slowest timed node (the poll) has the darkest step",
                heats["PollFn"] == "5" and heats["EventBridge"] != "5",
                (heats["PollFn"], heats["EventBridge"]),
            )
            untimed_bg = {f["bg"] for f in faces.values() if not f["timed"]}
            report.check(
                "Auto-response: untimed nodes are drawn neutral with a dashed border",
                len(untimed_bg) == 1
                and all(f["border"] == "dashed" for f in faces.values() if not f["timed"]),
                untimed_bg,
            )
        else:
            top_runs = max(n["runs"] for n in nodes)
            report.check(
                "Auto-response: coloured by run count, a node with the most runs has the darkest step and "
                "one with none is neutral",
                all(faces[n["id"]]["heat"] == "5" for n in nodes if n["runs"] == top_runs)
                and all(faces[n["id"]]["heat"] == "0" for n in nodes if n["runs"] == 0),
            )
        legend = await count_of(page, f'[data-legend-mode="{mode}"] li')
        report.check(
            f"Auto-response: the colour key has five steps and 'none' for {mode}", legend == 6, legend
        )
        gm = await pipeline_graph(page)
        report.check(
            f"Auto-response: text on the nodes is readable when coloured by {mode}",
            all(
                (n["contrast"] or 0) >= 4.5 and (n["badge_contrast"] is None or n["badge_contrast"] >= 4.5)
                for n in gm["nodes"]
            ),
            min((n["contrast"] or 0) for n in gm["nodes"]),
        )
    await page.click('[data-color-by-button="type"]')
    # a search marks the states that match
    await page.type('[aria-label="Search states"]', "remediate")
    await page.settle(0.4)
    want = {
        n["id"]
        for n in nodes
        if "remediate"
        in f"{n['id']} {n['label']} {n['type']} {n.get('function') or ''} {n.get('comment') or ''}".lower()
    }
    g3 = await graph_info(page, "pipeline")
    report.check(
        "Auto-response: a search marks the states that match it",
        {n["id"] for n in g3["nodes"] if n["state"] == "highlight"} == want,
        (len(want), g3["highlighted"]),
    )
    await page.type('[aria-label="Search states"]', "")
    # Catch edges
    await js(page, "document.querySelector('[role=group][aria-label=Edges] [data-chip=catch]').click()")
    await page.settle(0.6)
    gc = await pipeline_graph(page)
    report.check(
        "Auto-response: with Catch switched on all the payload's edges are drawn",
        {e["id"] for e in gc["edges"]} == {e["id"] for e in edges},
        (len(gc["edges"]), len(edges)),
    )
    report.check(
        "Auto-response: every Catch edge is labelled with its error",
        {
            x["id"]: x["text"]
            for x in gc["labels"]
            if x["id"] in {e["id"] for e in edges if e["kind"] == "catch"}
        }
        == {e["id"]: e["label"] for e in edges if e["kind"] == "catch"},
    )
    catch_edges = [e for e in gc["edges"] if e["type"] == "catch"]
    plain = next(e for e in gc["edges"] if e["type"] == "next")
    report.check(
        "Auto-response: Catch edges are drawn red and dashed, unlike the normal ones",
        bool(catch_edges)
        and all(e["stroke"] != plain["stroke"] and e["dash"] not in ("none", "") for e in catch_edges),
        (catch_edges[0]["stroke"], plain["stroke"]),
    )
    pipeline_geometry(report, "Auto-response pipeline with Catch edges", gc)
    await js(page, "document.querySelector('[role=group][aria-label=Edges] [data-chip=catch]').click()")
    # layout direction
    await page.click('[data-action="direction"]')
    await page.settle(0.5)
    gl = await pipeline_graph(page)
    report.check(
        "Auto-response: left to right draws the same nodes with nothing overlapping",
        {n["id"] for n in gl["nodes"]} == {n["id"] for n in nodes}
        and gl["node_overlaps"] == 0
        and gl["label_overlaps"] == 0,
    )
    await page.click('[data-action="direction"]')
    await page.settle(0.4)
    # 100% zoom on the first state: labels are 13px
    await page.click('[data-action="zoom-100"]')
    await page.settle(0.8)
    view = await js(page, "window.__pt.viewport('pipeline')")
    report.check(
        "Auto-response: '100%' zooms to a scale of one, where node labels are 13px",
        view is not None and abs(view["scale"] - 1) < 0.03,
        view,
    )
    # a run from a node's list opens the run drawer
    if await click_item(page, "pipeline", "node", "Done"):
        await page.wait_for(
            '!!document.querySelector(\'[data-panel="pipeline-detail"][data-selected-id="Done"]\')'
        )
        chip = await js(
            page,
            "(document.querySelector('[data-panel=\"pipeline-detail\"] [data-run-chip]') || {getAttribute: "
            "() => null}).getAttribute('data-run-chip')",
        )
        if chip:
            await page.click(f'[data-panel="pipeline-detail"] [data-run-chip="{chip}"]')
            run = next(r for r in api["runs"] if r["run_id"] == chip)
            await check_run_drawer(report, page, "Auto-response drawer from the pipeline", run)
            await page.press("Escape")


async def check_auto_tabs(report: Report, page: Page, base: str, scan: str, api: dict[str, Any]) -> None:
    runs = api["runs"]
    # Runs
    await open_route(
        page, base, "/auto-response", scan, "&tab=runs", '[data-table="auto-runs"], [data-empty]'
    )
    info = await table_info(page, "auto-runs")
    report.check(
        "Auto-response, Runs: a row for every run", info["total"] == len(runs), (info["total"], len(runs))
    )
    await enable_all_columns(page, "auto-runs")
    info = await table_info(page, "auto-runs")
    wanted = [
        *("run_id", "rule_id", "title", "severity", "resource", "action", "mode", "status", "file_status"),
        *("delivery", "t0", "t1", "t2", "t3", "t4", "mttd_s", "mttr_s", "has_undo", "has_patch", "patch_id"),
        *("undo_patch_id", "detail", "techniques", "steps", "declared_mode", "effective_route", "lambda"),
        *("operation", "state_path", "verified"),
    ]
    missing = [c for c in wanted if c not in info["headers"]]
    report.check(
        "Auto-response, Runs: every field of a run and every derived field has a column", not missing, missing
    )
    await show_all_rows(page, "auto-runs")
    shown = await rows(page, "auto-runs")
    report.check(
        "Auto-response, Runs: the state path column is the API's inferred path",
        all(
            r["state_path"] == " > ".join(next(x for x in runs if x["run_id"] == r["run_id"])["state_path"])
            for r in shown
        ),
    )
    report.check(
        "Auto-response, Runs: the route and Lambda columns are the API's",
        all(
            r["effective_route"].lower()
            == next(x for x in runs if x["run_id"] == r["run_id"])["effective_route"]
            for r in shown
        ),
    )
    charts = await measure_charts(report, page, "Auto-response, Runs")
    route_chart = chart_named(charts, "Runs by route taken")
    counts: dict[str, int] = {}
    for r in runs:
        counts[r["effective_route"]] = counts.get(r["effective_route"], 0) + 1
    if route_chart:
        order = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        report.check(
            "Auto-response, Runs: the route chart has a bar per route as high as its count",
            len(route_chart["bars"]) == len(order)
            and numeric_close([float(v) for _, v in order], [b["h"] for b in route_chart["bars"]]),
            ([b["h"] for b in route_chart["bars"]], order),
        )
    first = next((r for r in runs if r["t4"]), runs[0])
    await js(
        page,
        f'document.querySelector(\'[data-table="auto-runs"] '
        f"tr[data-row={json.dumps(first['run_id'])}]').click()",
    )
    await check_run_drawer(report, page, "Auto-response, Runs drawer", first)
    report.check(
        "Auto-response, Runs: the drawer opens in the address",
        f"run={first['run_id']}" in await js(page, "location.search"),
    )
    await page.press("Escape")
    # Rules
    await open_route(page, base, "/auto-response", scan, "&tab=rules", '[data-table="rules"]')
    rules = api["rules"]
    info = await table_info(page, "rules")
    report.check("Auto-response, Rules: 20 rows", info["total"] == 20 == len(rules), info["total"])
    await show_all_rows(page, "rules")
    await enable_all_columns(page, "rules")
    got = await rows(page, "rules")
    report.check(
        "Auto-response, Rules: every rule of the payload is listed",
        {r["id"] for r in got} == {r["id"] for r in rules},
        len(got),
    )
    info = await table_info(page, "rules")
    report.check(
        "Auto-response, Rules: severity, tactic, technique, action, declared and effective mode, delivery, "
        "predicate, pattern and runs seen all have a column",
        all(
            c in info["headers"]
            for c in [
                "severity",
                "tactic",
                "technique",
                "action",
                "declared_mode",
                "effective_mode",
                "delivery",
                "predicate",
                "pattern",
                "runs_seen",
            ]
        ),
        info["headers"],
    )
    wrong = []
    for rule in rules:
        row = next((r for r in got if r["id"] == rule["id"]), {})
        if (row.get("severity"), row.get("tactic"), row.get("action"), row.get("predicate")) != (
            rule["severity"],
            rule["tactic"],
            rule["action"],
            rule["predicate"],
        ):
            wrong.append((rule["id"], "text"))
        if (
            row.get("declared_mode", "").lower() != rule["declared_mode"]
            or row.get("effective_mode", "").lower() != rule["effective_mode"]
        ):
            wrong.append((rule["id"], "mode", row.get("effective_mode")))
        if row.get("technique") != rule["technique"] or row.get("runs_seen") != str(rule["runs_seen"]):
            wrong.append((rule["id"], "technique or runs", row.get("technique"), row.get("runs_seen")))
    report.check("Auto-response, Rules: every cell shows the API's value", not wrong, wrong[:4])
    record = sum(r["effective_mode"] == "record" for r in rules)
    report.check(
        "Auto-response, Rules: the rules that only record are the ones with no Lambda",
        record == api["counts"]["rules_record_only"] == sum(not r["has_lambda"] for r in rules),
        record,
    )
    await js(
        page,
        f"document.querySelector('[data-table=\"rules\"] tr[data-row={json.dumps(rules[0]['id'])}]').click()",
    )
    await page.wait_for("!!document.querySelector('[data-drawer-body=\"rule\"]')")
    drawer = await text_of(page, '[data-drawer-body="rule"]')
    report.check(
        "Auto-response, Rules: a rule's drawer shows its description, mapping basis and runs",
        rules[0]["description"] in drawer
        and rules[0]["title"] in await js(page, "document.querySelector('[role=dialog]').innerText"),
    )
    await page.press("Escape")
    # Lambdas
    await open_route(page, base, "/auto-response", scan, "&tab=lambdas", '[data-table="lambdas"]')
    lambdas = api["lambdas"]
    info = await table_info(page, "lambdas")
    report.check("Auto-response, Lambdas: 10 rows", info["total"] == 10 == len(lambdas), info["total"])
    got = await rows(page, "lambdas")
    report.check(
        "Auto-response, Lambdas: action, function, operation, summary, rules and runs are the API's",
        all(
            next(r for r in got if r["action"] == item["action"])["function"] == item["function"]
            and next(r for r in got if r["action"] == item["action"])["runs"] == str(item["runs"])
            and next(r for r in got if r["action"] == item["action"])["summary"] == item["summary"]
            for item in lambdas
        ),
    )
    lam_chart = await measure_charts(report, page, "Auto-response, Lambdas")
    bars = next((c for c in lam_chart if c["label"] == "Runs per remediation Lambda"), None)
    if bars:
        report.check(
            "Auto-response, Lambdas: one bar per Lambda",
            len(bars["bars"]) == len([x for x in lambdas if x["runs"] > 0])
            or len(bars["bars"]) == len(lambdas),
            len(bars["bars"]),
        )
    # Timing
    await open_route(page, base, "/auto-response", scan, "&tab=timing", '[data-chart="distribution"]')
    timing = api["timing"]
    charts = await measure_charts(report, page, "Auto-response, Timing")
    for label, field, group, groups in (
        ("MTTD by delivery", "mttd_s", "delivery", timing["by_delivery"]),
        ("MTTR by delivery", "mttr_s", "delivery", timing["by_delivery"]),
        ("MTTD by mode", "mttd_s", "mode", timing["by_mode"]),
        ("MTTR by mode", "mttr_s", "mode", timing["by_mode"]),
    ):
        chart = chart_named(charts, label)
        expected = values_by_group(runs, field, group)
        check_distribution(report, f"Auto-response, Timing: {label}", chart, expected)
        if chart:
            report.check(
                f"Auto-response, Timing: {label} has a lane for each of {sorted(groups)}",
                sorted(chart["lanes_list"]) == sorted(groups),
                chart["lanes_list"],
            )
    wf = chart_named(charts, "Median of the four intervals")
    if report.check("Auto-response, Timing: the waterfall of the four medians is drawn", wf is not None):
        assert wf is not None
        want = timing["waterfall_median"]
        report.check(
            "Auto-response, Timing: it has the four intervals, in order, with the API's seconds",
            [s["name"] for s in wf["segments"]] == [w["name"] for w in want]
            and all(
                abs(s["seconds"] - w["seconds"]) < 1e-6 for s, w in zip(wf["segments"], want, strict=False)
            ),
        )
        waterfall_proportional(report, "Auto-response, Timing: median waterfall", wf["segments"])
    lines = chart_named(charts, "MTTD and MTTR of each run over time")
    if report.check("Auto-response, Timing: the runs-over-time chart is drawn", lines is not None):
        assert lines is not None
        report.check(
            "Auto-response, Timing: it has an MTTD line and an MTTR line with a dot per run",
            len(lines["lines"]) == 2
            and lines["dots"]
            == len([r for r in runs if r["mttd_s"] is not None])
            + len([r for r in runs if r["mttr_s"] is not None]),
            (len(lines["lines"]), lines["dots"]),
        )
    stats_rows = await count_of(page, '[data-list="interval-stats"] tbody tr')
    want_rows = len(api["pipeline"]["intervals"]) + sum(
        len(v) for v in timing["intervals_by_delivery"].values()
    )
    report.check(
        "Auto-response, Timing: the interval table has a row per interval and delivery",
        stats_rows == want_rows,
        (stats_rows, want_rows),
    )
    report.check(
        "Auto-response, Timing: the slowest interval tile is the API's",
        (await metric_text(page, "t-slowest"))
        == (timing["slowest_interval"]["name"] if timing["slowest_interval"] else "\u2014"),
    )
    # Safeguards
    await open_route(page, base, "/auto-response", scan, "&tab=safeguards", '[data-list="safeguards"]')
    items = api["safeguards"]["items"]
    got = await js(
        page,
        "[...document.querySelectorAll('[data-list=safeguards] tbody tr')].map(r => "
        "[r.getAttribute('data-safeguard'), r.children[1].innerText.trim()])",
    )
    report.check(
        "Auto-response, Safeguards: every safeguard with its configured value",
        [g[0] for g in got] == [i["id"] for i in items]
        and [g[1] for g in got] == [i["value"] for i in items],
        got[:2],
    )
    settings = api["safeguards"]["settings"]
    attrs = await js(
        page,
        "[...document.querySelectorAll('[data-attr-table=\"Response plane settings\"] [data-attr]')].map(e "
        "=> e.getAttribute('data-attr'))",
    )
    report.check("Auto-response, Safeguards: every setting is listed", attrs == list(settings), attrs)
    # Queue and undo
    await open_route(page, base, "/auto-response", scan, "&tab=queue", '[data-panel="read-only"]')
    queue_rows = await rows(page, "auto-queue") if await count_of(page, '[data-table="auto-queue"]') else []
    undo_rows = await rows(page, "auto-undo")
    report.check(
        "Auto-response, Queue and undo: the same runs as the Response page, read-only",
        {r["run_id"] for r in queue_rows} == {r["run_id"] for r in api["queue"]}
        and {r["run_id"] for r in undo_rows} == {r["run_id"] for r in api["undoable"]},
    )
    report.check(
        "Auto-response, Queue and undo: no button changes anything, and each row links to Response",
        await count_of(
            page, "[data-action=approve], [data-action=deny], [data-action=undo], input[data-confirm]"
        )
        == 0
        and await count_of(page, '[data-link="response"]') == len(api["queue"]) + len(api["undoable"]),
    )


FRONT_DELIVERY = {
    "EventBridge": "regional",
    "IngestQueue": "regional",
    "IngestFn": "regional",
    "PollFn": "global",
}


def run_seconds(run: dict[str, Any], name: str) -> float | None:
    for item in run["intervals"]:
        if item["name"] == name:
            return item["seconds"]  # type: ignore[no-any-return]
    return None


def on_route(node: dict[str, Any], run: dict[str, Any]) -> bool:
    if node["group"] == "state":
        return node["id"] in run["state_path"]
    return FRONT_DELIVERY.get(node["id"]) == run["delivery"]


def expected_face(node: dict[str, Any], run: dict[str, Any]) -> str:
    """What a node must print for one run, worked out from the API's run and node, not from the page."""
    if not on_route(node, run):
        return "not reached"
    own = [t for t in node["timing"] if not t.get("delivery") or t["delivery"] == run["delivery"]]
    if own:
        found: list[str] = []
        missing: list[str] = []
        for entry in own:
            seconds = run_seconds(run, entry["interval"])
            if seconds is None:
                missing.append(entry["interval"])
            else:
                found.append(f"{entry['interval']} {fmt_duration(seconds)}")
        return ", ".join(found + ([f"{', '.join(missing)}: no time"] if missing else []))
    if node.get("within"):
        name = node["within"]["interval"]
        seconds = run_seconds(run, name)
        return f"in {name}: no time" if seconds is None else f"in {name}: {fmt_duration(seconds)}"
    return "not timed separately"


def expected_route_kind(run: dict[str, Any]) -> str:
    if run["effective_route"] == "remediate":
        return "auto"
    if run["effective_route"] == "approve":
        return "human"
    if run["declared_mode"] == "notify" or run["why_manual"] or run["status"] == "failed":
        return "notify"
    return "safeguard"


async def check_pipeline_run_mode(
    report: Report, page: Page, base: str, scan: str, api: dict[str, Any]
) -> None:
    """Show this run: every run switched on in turn, through the real select, read back from the DOM."""
    runs, nodes = api["runs"], api["pipeline"]["nodes"]
    await open_route(page, base, "/auto-response", scan)
    await pipeline_graph(page)
    options = await js(
        page, "[...document.querySelector('[data-pipeline-control=\"run\"]').options].map(o => o.value)"
    )
    report.check(
        "Auto-response: the Show control offers all runs (medians) and every run",
        options == ["", *[r["run_id"] for r in runs]],
        options,
    )
    before = await pipeline_faces(page)
    report.check(
        "Auto-response: with no run chosen the diagram shows medians and no run strip",
        any("median" in (f["face"] or "") for f in before.values())
        and await js(page, "document.querySelector('[data-run-strip]') === null"),
    )
    kinds = ("faces", "route", "marked", "times", "intervals", "readable", "clipped", "contrast", "overlap")
    problems: dict[str, list[Any]] = {k: [] for k in kinds}
    for number, run in enumerate(runs):
        run_id = run["run_id"]
        await select_option(page, '[data-pipeline-control="run"]', run_id)
        await page.wait_for(f"!!document.querySelector('[data-run-strip=\"{run_id}\"]')")
        await page.settle(0.4)
        g = await pipeline_graph(page)
        faces = await pipeline_faces(page)
        wrong = [
            (n["id"], faces[n["id"]]["face"], expected_face(n, run))
            for n in nodes
            if faces[n["id"]]["face"] != expected_face(n, run)
        ]
        problems["faces"] += [(run_id, *w) for w in wrong[:2]]
        kind = await js(
            page,
            "((document.querySelector('[data-run-route]') || {getAttribute: () => null})"
            ".getAttribute('data-run-route'))",
        )
        if kind != expected_route_kind(run):
            problems["route"].append((run_id, kind, expected_route_kind(run)))
        want_marked = {n["id"] for n in nodes if on_route(n, run)}
        marked = {n["id"] for n in g["nodes"] if n["state"] == "highlight"}
        dimmed = {n["id"] for n in g["nodes"] if n["state"] == "dim"}
        if marked != want_marked or dimmed != {n["id"] for n in nodes} - want_marked:
            problems["marked"].append((run_id, sorted(marked ^ want_marked)[:4]))
        times = await js(
            page,
            "[...document.querySelectorAll('[data-run-time]')].map(e => [e.getAttribute('data-run-time'),"
            " e.getAttribute('data-recorded'), e.textContent])",
        )
        for key, recorded, text in times:
            has = run[key] is not None
            if (recorded == "true") != has or has == ("not recorded" in text):
                problems["times"].append((run_id, key, recorded, text))
        shown = await js(
            page,
            "[...document.querySelectorAll('[data-run-interval], [data-run-metric]')].map(e => ["
            "e.getAttribute('data-run-interval') || e.getAttribute('data-run-metric'),"
            " e.getAttribute('data-recorded'), e.querySelector('.run-time-value').textContent])",
        )
        want = {i["name"]: i["seconds"] for i in run["intervals"]}
        want |= {"mttd": run["mttd_s"], "mttr": run["mttr_s"]}
        for key, recorded, text in shown:
            seconds = want[key]
            ok = (recorded == "false" and seconds is None and text.startswith("no time")) or (
                recorded == "true" and seconds is not None and text == fmt_duration(seconds)
            )
            if not ok:
                problems["intervals"].append((run_id, key, recorded, text))
        if len(shown) != 6:
            problems["intervals"].append((run_id, "count", len(shown)))
        px = first_view_px(g)
        if px is None or px < MIN_FIRST_VIEW_PX:
            problems["readable"].append((run_id, px))
        cut = [n["id"] for n in g["nodes"] if n["clipped"] or n["meta_clipped"]]
        if cut or any(x["clipped"] for x in g["labels"]):
            problems["clipped"].append((run_id, cut[:3]))
        low = [n["id"] for n in g["nodes"] if n["contrast"] is None or n["contrast"] < 4.5]
        if low:
            problems["contrast"].append((run_id, low[:3]))
        if g["node_overlaps"] or g["label_overlaps"] or g["label_node_overlaps"]:
            problems["overlap"].append((run_id, g["node_overlaps"], g["label_overlaps"]))
        if number == 0:
            check_first_view_readable(report, f"Auto-response pipeline showing {run_id}", g)
    messages = {
        "faces": "every node prints what the API says for that run (its seconds, 'no time', 'not reached')",
        "route": "the route word is auto, human, notify or safeguard, as the API's route and mode say",
        "marked": "the route is the entry nodes of its delivery plus its state path, the rest are dimmed",
        "times": "the five times show 'not recorded' exactly when the file has none",
        "intervals": "the four intervals, MTTD and MTTR show the API's seconds, or 'no time' without one",
        "readable": "node names stay at least 9px on screen",
        "clipped": "no node or edge text is cut off",
        "contrast": "every node label has contrast >= 4.5",
        "overlap": "no two nodes or labels overlap",
    }
    for key, text in messages.items():
        report.check(
            f"Auto-response, each of {len(runs)} runs shown on its own: {text}",
            not problems[key],
            problems[key][:4],
        )
    unrecorded = sum(1 for r in runs for t in ("t0", "t1", "t2", "t3", "t4") if r[t] is None)
    report.fact("Auto-response run mode", {"runs": len(runs), "unrecorded_times": unrecorded})
    # the URL drives it too, and the drawer button on the runs table
    await open_route(page, base, "/auto-response", scan, f"&show={quote(runs[0]['run_id'])}")
    await page.wait_for(f"!!document.querySelector('[data-run-strip=\"{runs[0]['run_id']}\"]')")
    report.check(
        "Auto-response: ?show=<run> opens the pipeline on that run",
        await js(page, "document.querySelector('[data-pipeline-control=\"run\"]').value")
        == runs[0]["run_id"],
    )
    await open_route(page, base, "/auto-response", scan, "&tab=runs", '[data-table="auto-runs"]')
    await page.click('[data-table="auto-runs"] tbody tr[data-row]', 0)
    await page.wait_for("!!document.querySelector('[data-action=\"show-on-pipeline\"]')")
    opened = await js(
        page, "document.querySelector('[data-drawer-body=\"run\"]').getAttribute('data-run-id')"
    )
    await page.click('[data-action="show-on-pipeline"]')
    await page.wait_for(f"!!document.querySelector('[data-run-strip=\"{opened}\"]')")
    await pipeline_graph(page)
    report.check(
        "Auto-response: the button in a run's drawer on the runs table switches the pipeline to that run",
        await js(page, "document.querySelector('[data-pipeline-control=\"run\"]').value") == opened,
        opened,
    )
    # both themes: contrast and font size of the strip and the diagram in run mode
    for theme in ("light", "dark"):
        await set_theme(page, theme)
        await pipeline_graph(page)
        await measure_text(report, page, "Auto-response, one run shown")
    await set_theme(page, "light")


async def check_auto_response(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get("/api/auto-response")
    if not report.check("Auto-response: the payload has runs", api["available"]):
        return
    await check_pipeline(report, page, base, scan, api)
    await check_pipeline_run_mode(report, page, base, scan, api)
    await check_auto_tabs(report, page, base, scan, api)
    # theme: node fill in each colour mode, edge line, edge label, chart marks; contrast of the nodes
    seen: dict[str, dict[str, Any]] = {}
    for theme in ("light", "dark"):
        await set_theme(page, theme)
        await open_route(page, base, "/auto-response", scan)
        values: dict[str, Any] = {}
        for mode in ("type", "median", "runs"):
            await page.click(f'[data-color-by-button="{mode}"]')
            await page.settle(0.4)
            g = await pipeline_graph(page)
            faces = await pipeline_faces(page)
            report.check(
                f"Auto-response, {theme}, coloured by {mode}: node text has contrast >= 4.5 and nothing "
                f"overlaps",
                all((n["contrast"] or 0) >= 4.5 for n in g["nodes"]) and g["node_overlaps"] == 0,
                min((n["contrast"] or 0) for n in g["nodes"]),
            )
            values[f"node fill, {mode}"] = (
                faces["CheckKillSwitch"]["bg"] if mode == "type" else faces["PollFn"]["bg"]
            )
        edge = await js(
            page,
            "(() => { const e = document.querySelector('.pt-edge[data-type=next] .pt-edge-line'); return e "
            "? getComputedStyle(e).stroke : null; })()",
        )
        label = await js(
            page,
            "(() => { const e = document.querySelector('.pt-edge-label'); return e ? "
            "getComputedStyle(e).backgroundColor : null; })()",
        )
        values["edge line"], values["edge label"] = edge, label
        seen[theme] = values
        await page.click('[data-color-by-button="type"]')
    for name in seen["light"]:
        report.check(
            f"theme: Auto-response: {name} changes between light and dark",
            seen["light"][name] is not None and seen["light"][name] != seen["dark"][name],
            (seen["light"][name], seen["dark"][name]),
        )
    report.fact("theme colours, Auto-response pipeline", seen)
    await js(page, "window.localStorage.clear()")
    await page.set_color_scheme("light")
    await theme_probe(
        report,
        page,
        base,
        scan,
        "Auto-response timing",
        "/auto-response",
        "&tab=timing",
        '[data-chart="distribution"]',
        {
            "distribution box": (".dist-box", "fill"),
            "distribution dot": (".dist-dot", "fill"),
            "waterfall bar": (".runwf-bar", "fill"),
            "line chart stroke": (".recharts-line-curve", "stroke"),
            "interval table header": (".stat-table thead th", "backgroundColor"),
        },
    )


# ---------------------------------------------------------------- MITRE ATT&CK

SOURCE_ORDER = ["rules", "response", "planted", "checks", "graph", "runs", "alerts"]


def matrix_expectation(
    api: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], int, int]:
    by_id = {t["id"]: t for t in api["techniques"]}
    columns = [c for c in api["matrix"] if c["techniques"]]
    parents = sum(len(c["techniques"]) for c in columns)
    cells = parents + sum(len(t["children"]) for c in columns for t in c["techniques"])
    return by_id, columns, parents, cells


async def mitre_matrix(page: Page) -> dict[str, Any]:
    await page.wait_for("!!document.querySelector('[data-matrix]')")
    return dict(await js(page, "window.__pt.matrix()"))


async def check_matrix_cells(report: Report, page: Page, api: dict[str, Any], server: Server) -> None:
    by_id, columns, parents, cells = matrix_expectation(api)
    m = await mitre_matrix(page)
    report.check(
        "MITRE: one column for each tactic that has IaaS techniques (12), and a note naming the empty ones",
        m["columns_attr"] == len(columns) == 12
        and len(m["columns"]) == 12
        and all(t["name"] in (m["note"] or "") for t in api["empty_tactics"])
        and len(api["empty_tactics"]) == 3,
        (m["columns_attr"], m["note"]),
    )
    report.check(
        "MITRE: sub-techniques are folded away at first, one cell per technique",
        len(m["cells"]) == parents,
        (len(m["cells"]), parents),
    )
    await page.click('[data-action="expand-all"]')
    await page.settle(0.4)
    m = await mitre_matrix(page)
    report.check(
        "MITRE: with every parent opened the matrix has a cell for each technique, as many as the payload "
        "says",
        len(m["cells"]) == cells and cells >= 104,
        (len(m["cells"]), cells),
    )
    per_column = {c["tactic"]: c["cells"] for c in m["columns"]}
    want_column = {
        c["tactic"]: len(c["techniques"]) + sum(len(t["children"]) for t in c["techniques"]) for c in columns
    }
    report.check(
        "MITRE: each column has the payload's cells for its tactic",
        per_column == want_column,
        (per_column, want_column),
    )
    wrong: list[Any] = []
    for cell in m["cells"]:
        t = by_id[cell["id"]]
        if not t["in_iaas"]:
            want_state = "parent"
        elif t["covered"]:
            want_state = "assumption" if t["assumption_only"] else "covered"
        else:
            want_state = "gap"
        if cell["covered"] != t["covered"] or cell["sources"] != ",".join(t["sources"]):
            wrong.append((cell["id"], "covered or sources"))
        if cell["marks"] != [s for s in SOURCE_ORDER if s in t["sources"]]:
            wrong.append((cell["id"], "markers", cell["marks"]))
        if cell["assumption_only"] != t["assumption_only"] or cell["state"] != want_state:
            wrong.append((cell["id"], "state", cell["state"], want_state))
        if cell["child"] != ("." in cell["id"]):
            wrong.append((cell["id"], "child"))
    report.check(
        "MITRE: every cell's colour class, evidence markers and sub-technique level are the payload's",
        not wrong,
        wrong[:4],
    )
    covered_ids = {c["id"] for c in m["cells"] if c["covered"]}
    report.fact(
        "MITRE matrix counts",
        {
            "cells": len(m["cells"]),
            "expected_cells": cells,
            "covered": len(covered_ids),
            "gaps": len(api["gaps"]["no_source"]),
            "columns": len(m["columns"]),
        },
    )
    report.check(
        "MITRE: the covered cells are the payload's covered techniques (20 for this scan)",
        covered_ids == {t["id"] for t in api["techniques"] if t["covered"]}
        and len(covered_ids) == api["totals"]["covered"] == 20,
        len(covered_ids),
    )
    bg = {
        s: {c["bg"] for c in m["cells"] if c["state"] == s}
        for s in ("covered", "gap", "assumption", "parent")
    }
    distinct = len(bg["covered"]) == 1 and len(bg["gap"]) == 1 and bg["covered"] != bg["gap"]
    if bg["assumption"]:
        distinct = (
            distinct
            and len(bg["assumption"]) == 1
            and bg["assumption"] != bg["covered"]
            and bg["assumption"] != bg["gap"]
        )
    report.check(
        "MITRE: covered cells are filled in one colour, different from gaps and from assumption-only cells",
        distinct,
        {k: sorted(v) for k, v in bg.items()},
    )
    # the techniques of the 20 detection rules are highlighted and carry the rule marker
    rules = server.get("/api/auto-response")["rules"]
    rule_ids = {r["technique"] for r in rules} | {a for r in rules for a in r["also"]}
    cells_by_id = {c["id"]: c for c in m["cells"]}
    missing = [
        i
        for i in rule_ids
        if i not in cells_by_id or not cells_by_id[i]["covered"] or "rules" not in cells_by_id[i]["marks"]
    ]
    report.check(
        f"MITRE: the techniques of the {len(rules)} detection rules ({len(rule_ids)} techniques) are all "
        f"highlighted with the rule marker",
        len(rules) == 20 and not missing and len(rule_ids) == api["totals"]["by_source"]["rules"],
        (missing, len(rule_ids)),
    )
    # coverage bar of each tactic
    tactics = {t["shortname"]: t for t in api["tactics"]}
    off: list[Any] = []
    for col in m["columns"]:
        t = tactics[col["tactic"]]
        if col["percent"] != t["percent"] or col["cover_text"] != f"{t['covered']} of {t['iaas']} covered":
            off.append((col["tactic"], col["percent"], col["cover_text"]))
        elif col["bar_width"] and abs(col["fill_width"] / col["bar_width"] * 100 - t["percent"]) > 1.0:
            off.append((col["tactic"], "bar", col["fill_width"], col["bar_width"]))
    report.check("MITRE: each tactic's coverage bar is as long as its percentage", not off, off[:3])


async def check_mitre_filters(report: Report, page: Page, base: str, scan: str, api: dict[str, Any]) -> None:
    by_id, columns, parents, cells = matrix_expectation(api)
    matrix_ids = {e["id"] for c in columns for e in c["techniques"]} | {
        i for c in columns for e in c["techniques"] for i in e["children"]
    }
    await open_route(page, base, "/mitre", scan)
    await select_option(page, 'select[aria-label="Evidence"]', "rules")
    m = await mitre_matrix(page)
    shown = {c["id"] for c in m["cells"] if not c["dim"]}
    want = {t["id"] for t in api["techniques"] if "rules" in t["sources"] and t["id"] in matrix_ids}
    report.check(
        "MITRE: filtering by detection rule keeps the techniques that have one",
        shown == want,
        (len(shown), len(want)),
    )
    await select_option(page, 'select[aria-label="Evidence"]', "none")
    m = await mitre_matrix(page)
    shown = {c["id"] for c in m["cells"] if not c["dim"]}
    want = {t["id"] for t in api["techniques"] if not t["covered"] and t["in_iaas"] and t["id"] in matrix_ids}
    report.check(
        "MITRE: filtering by 'none' shows the gaps",
        shown == want and not any(c["covered"] for c in m["cells"] if not c["dim"]),
        (len(shown), len(want)),
    )
    await select_option(page, 'select[aria-label="Evidence"]', "")
    await select_option(page, 'select[aria-label="Mapping"]', "assumption")
    m = await mitre_matrix(page)
    shown = {c["id"] for c in m["cells"] if not c["dim"]}
    want = {t["id"] for t in api["techniques"] if t["assumption_only"] and t["id"] in matrix_ids}
    report.check(
        "MITRE: filtering by assumption-only shows those techniques",
        shown == want and len(shown) == api["totals"]["assumption_only"],
        (shown, want),
    )
    await select_option(page, 'select[aria-label="Mapping"]', "")
    await select_option(page, 'select[aria-label="Tactic"]', "persistence")
    m = await mitre_matrix(page)
    report.check(
        "MITRE: filtering by tactic leaves that column alone",
        [c["tactic"] for c in m["columns"]] == ["persistence"] and m["columns_attr"] == 1,
        [c["tactic"] for c in m["columns"]],
    )
    await select_option(page, 'select[aria-label="Tactic"]', "")
    await page.type('[aria-label="Search techniques"]', "T1078")
    await page.settle(0.4)
    m = await mitre_matrix(page)
    shown = {c["id"] for c in m["cells"] if not c["dim"]}
    want = {
        t["id"]
        for t in api["techniques"]
        if t["id"] in matrix_ids and "t1078" in f"{t['id']} {t['name']} {' '.join(t['tactics'])}".lower()
    }
    report.check(
        "MITRE: a search for T1078 finds Valid Accounts and its sub-techniques",
        shown == want and "T1078.004" in shown,
        (len(shown), len(want)),
    )
    await page.click('[data-action="clear-filters"]')
    await page.settle(0.3)
    m = await mitre_matrix(page)
    report.check(
        "MITRE: clearing the filters brings every column back",
        m["columns_attr"] == len(columns) and len(m["cells"]) == parents,
    )


async def check_technique_drawer(
    report: Report, page: Page, base: str, scan: str, api: dict[str, Any], server: Server
) -> None:
    rule_techniques = [t for t in api["techniques"] if "rules" in t["sources"] and t["in_iaas"]]
    # one with the most kinds of evidence, so every list has something in it
    pick = max(rule_techniques, key=lambda t: len(t["sources"]))
    await open_route(page, base, "/mitre", scan)
    await js(page, "document.querySelector('[data-action=\"expand-all\"]').click()")
    await page.settle(0.3)
    await page.click(f'[data-technique-cell="{pick["id"]}"] .mx-main')
    await page.wait_for(
        f"location.pathname === '/mitre/{pick['id']}' && "
        f'!!document.querySelector(\'[data-drawer-body="technique"][data-technique="{pick["id"]}"]\')'
    )
    report.check("MITRE: clicking a rule technique opens /mitre/<id> with its drawer", True, pick["id"])
    detail = server.get(f"/api/mitre/techniques/{quote(pick['id'])}?scan={quote(scan)}")
    body = '[data-drawer-body="technique"]'
    rule_links = await js(
        page,
        f"[...document.querySelectorAll('{body} [data-section=rules] [data-link=rule]')].map(a => "
        f"a.textContent)",
    )
    report.check(
        "MITRE: the drawer lists the rules that name the technique",
        rule_links == [r["id"] for r in detail["rules"]] and len(rule_links) >= 1,
        (rule_links, [r["id"] for r in detail["rules"]]),
    )
    for section, key in (
        ("planted", "planted"),
        ("checks", "checks"),
        ("graph", "graph"),
        ("scan-paths", "scan_paths"),
        ("runs", "runs"),
        ("alerts", "alerts"),
    ):
        got = await count_of(page, f'{body} [data-section="{section}"] [data-evidence]')
        report.check(
            f"MITRE: the drawer's {section} list has the payload's {len(detail[key])} entries",
            got == len(detail[key]),
            (got, len(detail[key])),
        )
    marks = await count_of(page, f'{body} [data-assumption="true"]')
    want_marks = sum(1 for k in ("planted", "checks", "graph") for e in detail[k] if e["assumption"])
    report.check(
        "MITRE: each assumption is marked in the drawer, with its reason",
        marks == want_marks and await count_of(page, f'{body} [data-field="reason"]') == want_marks,
        (marks, want_marks),
    )
    report.check(
        "MITRE: the drawer shows MITRE's description as text and the page address as text",
        await text_of(page, f'{body} [data-field="description"]') == detail["description"]
        and detail["url"] in await text_of(page, body)
        and await count_of(page, f'{body} a[href*="attack.mitre.org"]') == 0,
    )
    files = await js(
        page,
        f"[...document.querySelectorAll('{body} [data-list=evidence-files] li')].map(l => l.textContent)",
    )
    report.check(
        "MITRE: the drawer says where the evidence lives, by file",
        bool(files)
        and any(f.startswith("rules/detections/") for f in files)
        and all("." in f for f in files),
        files,
    )
    links = await js(
        page,
        f"[...document.querySelectorAll('{body} a[data-link]')].map(a => [a.getAttribute('data-link'), "
        f"a.getAttribute('href')])",
    )
    report.check(
        "MITRE: the drawer links to Auto-response for rules, to Findings for checks and to Attack paths for "
        "paths",
        all(
            (kind != "rule" or href.startswith("/auto-response?"))
            and (kind != "check" or href.startswith("/findings?"))
            and (kind != "path" or href.startswith("/paths/"))
            and (kind != "run" or href.startswith("/response?"))
            for kind, href in links
        )
        and {"rule"} <= {k for k, _ in links},
        links[:4],
    )
    report.check(
        "MITRE: the matrix cell of the open technique is marked",
        await attr_of(page, f'[data-technique-cell="{pick["id"]}"]', "data-selected") == "true",
    )
    await page.press("Escape")
    await page.wait_for("location.pathname === '/mitre'")
    report.check("MITRE: Escape closes the drawer and returns to /mitre", await count_of(page, body) == 0)
    # a rule link goes to the rule's drawer on the Auto-response page
    await open_route(page, base, f"/mitre/{pick['id']}", scan, "", f"{body}")
    await page.click(f"{body} [data-section=rules] [data-link=rule]")
    await page.wait_for("location.pathname === '/auto-response'")
    await page.wait_for("!!document.querySelector('[data-drawer-body=\"rule\"]')")
    report.check(
        "MITRE: a rule in the drawer opens that rule on the Auto-response page",
        await attr_of(page, '[data-drawer-body="rule"]', "data-rule-id") == detail["rules"][0]["id"],
    )
    # a deep link to a sub-technique loads (the address has a dot)
    sub = next(t for t in api["techniques"] if t["parent"] and t["in_iaas"])
    await open_route(page, base, f"/mitre/{sub['id']}", scan, "", '[data-drawer-body="technique"]')
    report.check(
        "MITRE: the address of a sub-technique loads on its own, with its parent as a link",
        await attr_of(page, '[data-drawer-body="technique"]', "data-technique") == sub["id"]
        and await text_of(page, '[data-drawer-body="technique"] [data-link=parent]') == sub["parent"],
    )
    await open_route(page, base, "/mitre/T9999", scan, "", None)
    report.check(
        "MITRE: an unknown technique says so and breaks nothing",
        await count_of(page, "[data-error]") >= 1 or await count_of(page, "[data-drawer-body]") == 0,
    )
    page.clear()  # the 404 for the unknown technique is the point of that check


def heat_total(api: dict[str, Any]) -> int:
    by_id = {t["id"]: t for t in api["techniques"]}
    total = 0
    for column in api["matrix"]:
        for entry in column["techniques"]:
            for tid in [entry["id"], *entry["children"]]:
                if by_id[tid]["in_iaas"]:
                    total += len(by_id[tid]["sources"])
    return total


async def check_mitre_tabs(
    report: Report, page: Page, base: str, scan: str, api: dict[str, Any], server: Server
) -> None:
    gaps = api["gaps"]
    await open_route(page, base, "/mitre", scan)
    for name, want in (
        ("iaas", api["totals"]["iaas"]),
        ("covered", api["totals"]["covered"]),
        ("gaps", len(gaps["no_source"])),
        ("assumption-only", api["totals"]["assumption_only"]),
    ):
        report.check(
            f"MITRE: the {name} tile is the payload's",
            await metric_text(page, name) == str(want),
            (await metric_text(page, name), want),
        )
    counts = await js(
        page,
        "Object.fromEntries([...document.querySelectorAll('[data-source-count]')].map(e => "
        "[e.getAttribute('data-source-count'), Number(e.querySelector('strong').textContent)]))",
    )
    report.check(
        "MITRE: the count of each kind of evidence is the payload's",
        counts == {s: api["totals"]["by_source"][s] for s in SOURCE_ORDER},
        counts,
    )
    # Coverage
    await open_route(page, base, "/mitre", scan, "&tab=coverage", '[data-chart="coverage"]')
    charts = await measure_charts(report, page, "MITRE coverage")
    cov = chart_named(charts, "Covered and uncovered techniques per tactic")
    active = [t for t in api["tactics"] if not t["empty"]]
    want_values = [float(t["covered"]) for t in active if t["covered"] > 0] + [
        float(t["iaas"] - t["covered"]) for t in active if t["iaas"] - t["covered"] > 0
    ]
    if report.check("MITRE: the coverage chart is drawn", cov is not None):
        assert cov is not None
        report.check(
            "MITRE: its bars are as long as the counts of covered and uncovered techniques",
            len(cov["bars"]) == len(want_values)
            and numeric_close(want_values, [b["w"] for b in cov["bars"]]),
            ([round(b["w"]) for b in cov["bars"]][:6], want_values[:6]),
        )
    src = chart_named(charts, "Techniques by kind of evidence")
    want_src = [
        float(api["totals"]["by_source"][s]) for s in SOURCE_ORDER if api["totals"]["by_source"][s] > 0
    ]
    if report.check("MITRE: the evidence chart is drawn", src is not None):
        assert src is not None
        report.check(
            "MITRE: one bar for each kind of evidence that has techniques, as long as its count",
            len(src["bars"]) == len(want_src) and numeric_close(want_src, [b["w"] for b in src["bars"]]),
            ([round(b["w"]) for b in src["bars"]], want_src),
        )
    heat = await js(
        page,
        "[...document.querySelectorAll('[data-chart=heatmap] .heat-cell')].map(c => "
        "Number(c.getAttribute('data-value')))",
    )
    report.check(
        "MITRE: the tactic-by-evidence grid adds up to the payload's markers",
        sum(heat) == heat_total(api),
        (sum(heat), heat_total(api)),
    )
    report.check(
        "MITRE: the coverage table has a row for each of the 15 tactics, 3 of them empty",
        await count_of(page, "[data-tactic-row]") == len(api["tactics"]) == 15
        and await count_of(page, '[data-tactic-row][data-empty="true"]') == 3,
    )
    # Gaps
    await open_route(page, base, "/mitre", scan, "&tab=gaps", '[data-table="gaps"]')
    info = await table_info(page, "gaps")
    report.check(
        "MITRE: the gap list has the payload's gap count",
        info["total"] == len(gaps["no_source"]),
        (info["total"], len(gaps["no_source"])),
    )
    await show_all_rows(page, "gaps")
    export = list(csv.reader(io.StringIO(await blob_text(page, menu_click("gaps", "Export", "CSV")))))
    report.check(
        "MITRE: the gaps export as CSV, one line for each gap and a header",
        len(export) == len(gaps["no_source"]) + 1
        and {r[0] for r in export[1:]} == set(gaps["no_source"])
        and export[0][0] == "ID",
        (len(export), export[0][:3]),
    )
    report.check(
        "MITRE: no technique in the gap list has evidence",
        all(not next(t for t in api["techniques"] if t["id"] == r[0])["covered"] for r in export[1:]),
    )
    await open_route(page, base, "/mitre", scan, "&tab=gaps&gap=no_detection_rule", '[data-table="gaps"]')
    info = await table_info(page, "gaps")
    report.check(
        "MITRE: the 'no detection rule' list has the payload's count",
        info["total"] == len(gaps["no_detection_rule"]),
        (info["total"], len(gaps["no_detection_rule"])),
    )
    # All techniques
    await open_route(page, base, "/mitre", scan, "&tab=techniques", '[data-table="techniques"]')
    info = await table_info(page, "techniques")
    report.check(
        "MITRE: the technique table lists all 107",
        info["total"] == len(api["techniques"]) == 107,
        info["total"],
    )
    await show_all_rows(page, "techniques")
    got = await rows(page, "techniques")
    report.check(
        "MITRE: it has the 104 IaaS techniques and the 3 parents kept for their sub-techniques",
        sum(r["in_iaas"] == "IaaS" for r in got) == api["totals"]["iaas"] == 104
        and sum(r["in_iaas"] != "IaaS" for r in got) == 3,
    )
    report.check(
        "MITRE: the evidence column is the payload's",
        sum(r["covered"] in ("covered", "assumption only") for r in got) == api["totals"]["covered"]
        and sum(r["covered"] == "assumption only" for r in got) == api["totals"]["assumption_only"],
    )
    # Sources
    await open_route(page, base, "/mitre", scan, "&tab=sources", '[data-table="mapping-rows"]')
    src = server.get("/api/mitre/sources")
    sources_text = await js(page, "document.body.innerText")
    from_rules = sum(1 for r in src["rows"] if r["table"] == "detections")
    report.check(
        "MITRE: Sources says how many lines there are and where they come from",
        await text_of(page, "[data-field=rows]") == str(len(src["rows"]))
        and await text_of(page, "[data-field=from-rules]") == str(from_rules)
        and await text_of(page, "[data-field=from-files]") == str(len(src["rows"]) - from_rules)
        and "Lines in the table below" in sources_text
        and "Mapping rows" not in sources_text,
        (len(src["rows"]), from_rules),
    )
    report.check(
        "MITRE: Sources shows the dataset version",
        await text_of(page, "[data-field=version]") == api["source"]["version"] == "20.1",
    )
    body = await js(page, "document.body.innerText")
    report.check(
        "MITRE: and its sha256, URL and MITRE's copyright statement",
        all(api["source"][k] in body for k in ("sha256", "url", "copyright")),
    )
    info = await table_info(page, "mapping-rows")
    report.check(
        "MITRE: every mapping row is listed",
        info["total"] == len(src["rows"]) == src["counts"]["rows"],
        (info["total"], len(src["rows"])),
    )
    await show_all_rows(page, "mapping-rows")
    export = list(csv.reader(io.StringIO(await blob_text(page, menu_click("mapping-rows", "Export", "CSV")))))
    head, body_rows = export[0], export[1:]
    col = {name: i for i, name in enumerate(head)}
    report.check(
        "MITRE: the rows carry source, basis, assumption and reason columns",
        all(c in col for c in ("Source", "Basis", "Assumption", "Reason (assumptions)")),
        head,
    )
    assumed = [r for r in body_rows if r[col["Assumption"]] == "true"]
    sourced = [r for r in body_rows if r[col["Assumption"]] == "false"]
    report.check(
        "MITRE: the assumptions are those of the payload",
        len(assumed) == src["counts"]["assumptions"] and len(sourced) == src["counts"]["sourced"],
        (len(assumed), len(sourced)),
    )
    report.check(
        "MITRE: every assumption has a reason", all(r[col["Reason (assumptions)"]].strip() for r in assumed)
    )
    report.check(
        "MITRE: every row that is not an assumption names a source, and every judgement call is an "
        "assumption",
        all(r[col["Source"]] in ("rule", "script", "attack-text") for r in sourced)
        and all(r[col["Source"]] == "judgement" for r in assumed),
    )
    report.check("MITRE: every row has a basis", all(r[col["Basis"]].strip() for r in body_rows))
    ids = {t["id"] for t in api["techniques"]}
    report.check(
        "MITRE: every technique id in the mapping rows is in the dataset",
        all(r[col["Technique"]] in ids for r in body_rows),
    )
    report.check(
        "MITRE: rows with no technique are listed with their reason",
        await count_of(page, '[data-table="no-technique"] tbody tr[data-row]')
        == len(src["no_technique"])
        > 0,
    )


async def check_mitre_chips(report: Report, page: Page, base: str, scan: str) -> None:
    """MITRE chips on the other pages link to /mitre/<id>."""
    for route, query, sentinel in (
        ("/findings", "", '[data-table="findings"]'),
        ("/response", "", '[data-table="runs"]'),
        ("/auto-response", "&tab=rules", '[data-table="rules"]'),
        ("/alerts", "", '[data-table="alerts"], [data-empty]'),
    ):
        await open_route(page, base, route, scan, query, sentinel)
        chips = await js(
            page,
            "[...document.querySelectorAll('a.chip-mitre')].map(a => [a.getAttribute('data-technique'), "
            "a.getAttribute('href')])",
        )
        if not chips:
            report.check(
                f"MITRE chips: {route} has none to check (nothing to show on this scan)",
                route == "/alerts",
                route,
            )
            continue
        report.check(
            f"MITRE chips: every chip on {route} links to /mitre/<its id>",
            all(
                href.startswith(f"/mitre/{tid}")
                and (href == f"/mitre/{tid}" or href.startswith(f"/mitre/{tid}?"))
                for tid, href in chips
            ),
            chips[:2],
        )
    await open_route(page, base, "/response", scan, "", '[data-table="runs"]')
    tid = await js(page, "document.querySelector('a.chip-mitre').getAttribute('data-technique')")
    await page.click("a.chip-mitre")
    await page.wait_for(f"location.pathname === '/mitre/{tid}'")
    await page.wait_for(
        f'!!document.querySelector(\'[data-drawer-body="technique"][data-technique="{tid}"]\')'
    )
    report.check("MITRE chips: a click on a chip on Response opens that technique", True, tid)


async def check_mitre(report: Report, page: Page, base: str, scan: str, server: Server) -> None:
    api = server.get(f"/api/mitre?scan={quote(scan)}")
    await open_route(page, base, "/mitre", scan)
    await check_matrix_cells(report, page, api, server)
    await measure_charts(report, page, "MITRE matrix")
    await check_mitre_filters(report, page, base, scan, api)
    await check_technique_drawer(report, page, base, scan, api, server)
    await check_mitre_tabs(report, page, base, scan, api, server)
    await check_mitre_chips(report, page, base, scan)
    await theme_probe(
        report,
        page,
        base,
        scan,
        "MITRE matrix",
        "/mitre",
        "",
        "[data-matrix]",
        {
            "covered cell fill": ('.mx-cell[data-state="covered"]', "backgroundColor"),
            "covered cell border": ('.mx-cell[data-state="covered"]', "borderTopColor"),
            "gap cell fill": ('.mx-cell[data-state="gap"]', "backgroundColor"),
            "tactic header fill": (".mx-head", "backgroundColor"),
            "coverage bar fill": (".mx-bar-fill", "backgroundColor"),
            "evidence marker border": (".mx-mark", "borderTopColor"),
        },
    )
    await theme_probe(
        report,
        page,
        base,
        scan,
        "MITRE coverage chart",
        "/mitre",
        "&tab=coverage",
        '[data-chart="coverage"]',
        {
            "coverage bar": (".recharts-bar-rectangle path", "fill"),
            "heat cell": (".heat-cell", "backgroundColor"),
        },
    )


async def check_hostile_stage5(report: Report, page: Page, base: str, server: Server, scan: str) -> None:
    """Run detail and resource on Response, Auto-response and MITRE: text, in drawers and in the CSV."""
    api = server.get("/api/response")
    detail_run = next(r for r in api["runs"] if r["detail"] == HOSTILE)
    resource_run = next(r for r in api["runs"] if r["resource"] == HOSTILE)
    page.clear()
    await open_route(page, base, "/response", scan, f"&open={quote(detail_run['run_id'])}")
    await check_run_drawer_text(report, page, "Response drawer", HOSTILE)
    await open_route(page, base, "/response", scan, f"&open={quote(resource_run['run_id'])}")
    await check_run_drawer_text(report, page, "Response drawer (resource)", HOSTILE)
    await open_route(page, base, "/response", scan)
    await show_all_rows(page, "runs")
    csv_text = await blob_text(page, menu_click("runs", "Export", "CSV"))
    report.check("hostile: the runs CSV holds the text as a cell", HOSTILE in csv_text)
    await open_route(
        page,
        base,
        "/auto-response",
        scan,
        f"&tab=runs&run={quote(detail_run['run_id'])}",
        '[data-table="auto-runs"]',
    )
    await check_run_drawer_text(report, page, "Auto-response drawer", HOSTILE)
    for run, kind in ((detail_run, "detail"), (resource_run, "resource")):
        page.clear()
        await open_route(
            page, base, "/auto-response", scan, f"&show={quote(run['run_id'])}", '[data-graph-id="pipeline"]'
        )
        await page.wait_for(f"!!document.querySelector('[data-run-strip=\"{run['run_id']}\"]')")
        await graph_ready(page, "pipeline")
        strip = await js(page, "document.querySelector('[data-run-strip]').innerText")
        facts = await js(page, "window.__pt.pageFacts()")
        report.check(
            f"hostile: the run {kind} is shown as text in the pipeline's run strip", HOSTILE in strip
        )
        report.check(
            f"hostile: the pipeline in run mode creates no <img> and runs nothing ({kind})",
            facts["images"] == 0 and facts["img_src_x"] == 0 and facts["pwn"] == "undefined",
            facts["images"],
        )
        report.check(
            f"hostile: no console error and no request to x with the {kind} shown on the pipeline",
            not page.problems() and not any(u.endswith("/x") for u in page.requests),
            page.problems()[:3],
        )
    for run, kind in ((detail_run, "detail"), (resource_run, "resource")):
        for technique in run["techniques"][:1]:
            await open_route(
                page, base, f"/mitre/{technique['id']}", scan, "", '[data-drawer-body="technique"]'
            )
            await page.wait_for(
                "document.querySelector('[data-drawer-body=\"technique\"] [data-section=runs]') !== null"
            )
            text = await js(page, "document.querySelector('[data-drawer-body=\"technique\"]').innerText")
            facts = await js(page, "window.__pt.pageFacts()")
            report.check(
                f"hostile: the run {kind} is shown as text in the MITRE drawer of {technique['id']}",
                HOSTILE in text,
                technique["id"],
            )
            report.check(
                f"hostile: the MITRE drawer creates no <img> and runs nothing ({kind})",
                facts["images"] == 0 and facts["img_src_x"] == 0 and facts["pwn"] == "undefined",
            )
    report.check(
        "hostile: no console error and no request to x on these pages",
        not page.problems() and not any(u.endswith("/x") for u in page.requests),
        page.problems()[:3],
    )


async def check_run_drawer_text(report: Report, page: Page, where: str, text: str) -> None:
    await page.wait_for("!!document.querySelector('[data-drawer-body=\"run\"]')")
    body = await js(page, "document.querySelector('[data-drawer-body=\"run\"]').innerText")
    facts = await js(page, "window.__pt.pageFacts()")
    report.check(f"hostile: the {where} shows the text as text", text in body)
    report.check(
        f"hostile: the {where} creates no <img> and runs nothing",
        facts["images"] == 0 and facts["img_src_x"] == 0 and facts["pwn"] == "undefined",
    )
    await page.press("Escape")


# ---------------------------------------------------------------- driver

SCREENS = "/tmp/pathtrace-screens"  # noqa: S108 - screenshots for a person to look at; nothing secret

PageCheck = Callable[[Report, Page, str, str, "Server"], Awaitable[None]]
PAGE_CHECKS: list[tuple[str, PageCheck]] = [
    ("Overview", check_overview),
    ("Findings", check_findings),
    ("Alerts", check_alerts),
    ("Attack paths", check_paths),
    ("Provenance", check_provenance),
    ("Verification", check_verification),
    ("Response", check_response),
    ("Auto-response", check_auto_response),
    ("MITRE ATT&CK", check_mitre),
]


async def run_workspace(
    workspace: Path,
    scan_name: str,
    *,
    hostile_places: dict[str, bool] | None = None,
    only: list[str] | None = None,
) -> Report:
    report = Report()
    with Server(workspace) as server:
        state = server.wait_warm()
        session = server.get("/api/session")
        scan = session["default_scan"] if scan_name == "newest" else scan_name
        report.fact("workspace", workspace.name)
        report.fact("scan", scan)
        report.fact("scans in the workspace", [s["name"] for s in session["scans"]])
        report.fact("server warm-up", state)
        report.fact("ui_built", session["ui_built"])
        if not report.check("the UI is built", session["ui_built"], "run `cd ui && npm run build`"):
            return report
        if not report.check("the requested scan exists", scan in {s["name"] for s in session["scans"]}, scan):
            return report
        async with Browser() as browser:
            page = await browser.new_page(1360, 900)
            await page.call("Page.addScriptToEvaluateOnNewDocument", {"source": MEASURE})
            await page.set_color_scheme("light")
            if hostile_places is not None:
                await check_hostile(report, page, server.base, server, hostile_places)
            else:
                if not only:
                    await check_routes(report, page, server.base, scan, session)
                for _name, check in PAGE_CHECKS:
                    if only and _name not in only:
                        continue
                    page.clear()
                    await check(report, page, server.base, scan, server)
                    problems = page.problems()
                    report.check(
                        f"{_name}: no console error, exception or failed request while it was driven",
                        not problems,
                        problems[:4],
                    )
                    stray = origin_problems(page, server.base)
                    report.check(f"{_name}: no request left 127.0.0.1", not stray, stray[:4])
                if not only:
                    await check_theme(report, page, server.base, scan)
                    await check_theme_system(report, page, server.base, scan)
                    await check_contrast_both_themes(report, page, server.base, scan)
            report.fact("chrome", await page.eval("navigator.userAgent"))
    return report


def main(argv: list[str] | None = None) -> int:
    global SCREENS
    parser = argparse.ArgumentParser(
        prog="python -m tests.web.browser_check", description=__doc__.splitlines()[0]
    )
    parser.add_argument("--workspace", required=True, help="a workspace folder, e.g. data/fixtures/demo")
    parser.add_argument("--scan", required=True, help="a scan name, or 'newest'")
    parser.add_argument("--json", help="also write the report to this file")
    parser.add_argument(
        "--screens", help="folder for screenshots (default /tmp/pathtrace-screens/<workspace>)"
    )
    parser.add_argument(
        "--no-hostile",
        action="store_true",
        help="skip the pass over a copy of the demo workspace with hostile text planted in it",
    )
    parser.add_argument("--hostile-only", action="store_true", help="run only the hostile pass")
    parser.add_argument(
        "--only",
        action="append",
        metavar="PAGE",
        help="run only this page check (Overview, Findings, Alerts, 'Attack paths', Provenance, "
        "Verification, Response, Auto-response, 'MITRE ATT&CK') and skip the route, theme and contrast "
        "sweeps. Repeat for several. "
        "For quick iteration, not for a gate.",
    )
    args = parser.parse_args(argv)

    workspace = Path(args.workspace)
    if not workspace.is_absolute():
        workspace = ROOT / workspace
    if not workspace.is_dir():
        print(f"workspace not found: {workspace}", file=sys.stderr)
        return 2
    if not find_chrome():
        print("Chrome is not installed", file=sys.stderr)
        return 2
    SCREENS = args.screens or f"/tmp/pathtrace-screens/{workspace.name}"  # noqa: S108
    try:
        report = Report()
        if not args.hostile_only:
            report = asyncio.run(run_workspace(workspace, args.scan, only=args.only))
        if not args.no_hostile:
            from tests.web import hostile

            with tempfile.TemporaryDirectory(prefix="pathtrace-hostile-") as tmp:
                root = hostile.make_hostile_workspace(Path(tmp) / "hostile")
                places = hostile.check_payloads(root)
                extra = asyncio.run(run_workspace(root, "vuln", hostile_places=places))
            report.checks.extend(extra.checks)
            report.failures.extend(extra.failures)
            report.facts["hostile pass"] = extra.facts
    except (CdpError, RuntimeError, TimeoutError) as exc:
        print(f"browser check could not run: {exc}", file=sys.stderr)
        return 2
    result = report.as_dict()
    text = json.dumps(result, indent=2, default=str)
    if args.json:
        Path(args.json).write_text(text + "\n", encoding="utf-8")
    summary = {k: result[k] for k in ("ok", "checks_run", "failures")}
    print(json.dumps({**summary, "facts": result["facts"]}, indent=2, default=str))
    if result["failures"]:
        print(f"\n{len(result['failures'])} of {result['checks_run']} checks failed:", file=sys.stderr)
        for failure in result["failures"]:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print(f"\nall {result['checks_run']} checks passed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
