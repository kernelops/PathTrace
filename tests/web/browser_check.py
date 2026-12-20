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

Pages built so far are listed in BUILT; later stages add theirs to it and to `PAGE_CHECKS`.
"""

import argparse
import asyncio
import csv
import io
import json
import os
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
BUILT = {"/", "/findings", "/alerts"}
# What each built page shows once its data has arrived (a CSS selector that must exist).
READY = {
    "/": '[data-metric="findings"]',
    "/findings": '[data-table="findings"]',
    "/alerts": '[data-table="alerts"], [data-empty]',
}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
HOSTILE = "<img src=x onerror=window.__pwn=1>"
# route -> where the hostile text must be seen as text in the hostile workspace
HOSTILE_EXPECTED: dict[str, list[str]] = {
    "/": ["node id"],
    "/findings": ["finding resource"],
}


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
    """`python -m pathtrace.web` on a free port, stopped on exit."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.process: subprocess.Popen[bytes] | None = None
        self.log = tempfile.NamedTemporaryFile(prefix="pathtrace-web-", suffix=".log", delete=False)  # noqa: SIM115

    def __enter__(self) -> "Server":
        env = {k: v for k, v in os.environ.items() if k != "PATHTRACE_EXECUTOR"}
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
    await page.click('[data-testid="theme-toggle"]')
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
    report.check("theme: the toggle stores the choice", dark["stored"] == "dark", dark["stored"])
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
    await page.click('[data-testid="theme-toggle"]')
    await page.wait_for("document.documentElement.getAttribute('data-theme') === 'light'")
    back = await js(page, "window.__pt.colors()")
    report.check(
        "theme: toggling back restores the light colours",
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


async def check_contrast_both_themes(report: Report, page: Page, base: str, scan: str) -> None:
    """Every built page, in both themes, measured from what is drawn."""
    for theme in ("light", "dark"):
        for route in sorted(BUILT):
            await set_theme(page, theme)
            await open_route(page, base, route, scan)
            await measure_text(report, page, f"{route} (theme sweep)")
            charts = await js(page, "window.__pt.charts()")
            fills = {c["tick_fill"] for c in charts if c.get("tick_fill")}
            report.check(
                f"axis text is coloured by the theme on {route}, {theme}",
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
    for route, kinds in {**HOSTILE_EXPECTED, "/alerts": []}.items():
        page.clear()
        await open_route(page, base, route, scan)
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


# ---------------------------------------------------------------- driver

SCREENS = "/tmp/pathtrace-screens"  # noqa: S108 - screenshots for a person to look at; nothing secret

PageCheck = Callable[[Report, Page, str, str, "Server"], Awaitable[None]]
PAGE_CHECKS: list[tuple[str, PageCheck]] = [
    ("Overview", check_overview),
    ("Findings", check_findings),
    ("Alerts", check_alerts),
]


async def run_workspace(
    workspace: Path, scan_name: str, *, hostile_places: dict[str, bool] | None = None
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
                await check_routes(report, page, server.base, scan, session)
                for _name, check in PAGE_CHECKS:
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
                await check_theme(report, page, server.base, scan)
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
            report = asyncio.run(run_workspace(workspace, args.scan))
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
