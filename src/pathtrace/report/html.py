"""The HTML report (phase S9, task S9.2).

One self-contained file: inline CSS, inline SVG, no script, no external request, no link. It can be opened
from disk, attached to an email, or printed to PDF.

Every string that came from the account (names, tags, descriptions, pulse names, evidence) is escaped with
`html.escape` before it is placed in the page. The page also carries a Content-Security-Policy that allows no
script and no remote resource, so hostile text in a tag could not run or call out even if an escape were
missed. The tests plant `<script>` and attribute-breaking text and read the output.
"""

import json
from collections.abc import Sequence
from html import escape
from typing import Any

from pathtrace.report.build import PathSection, Report

CSS = "".join(
    [
        "body{font:14px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;max-width:1000px;",
        "margin:2em auto;padding:0 1em;color:#1b1f23}",
        "h1{font-size:1.7em;margin-bottom:0}",
        "h2{margin-top:2em;border-bottom:1px solid #d0d7de;padding-bottom:.2em}h3{margin-top:1.6em}",
        "table{border-collapse:collapse;width:100%;margin:.6em 0;font-size:13px}",
        "th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;",
        "word-break:break-word}th{background:#f6f8fa}",
        ".small{color:#57606a;font-size:12px}.crit{color:#a40e26;font-weight:600}",
        ".high{color:#c2410c;font-weight:600}.medium{color:#92400e}.low{color:#3f6212}",
        ".cards{display:flex;flex-wrap:wrap;gap:.8em}",
        ".card{border:1px solid #d0d7de;border-radius:6px;padding:.5em 1em;min-width:120px}",
        ".card b{display:block;font-size:1.6em}",
        "code,pre{font:12px/1.4 ui-monospace,Consolas,monospace;background:#f6f8fa}",
        "pre{padding:.6em;overflow:auto}",
        ".note{border-left:4px solid #d4a72c;background:#fff8c5;padding:.4em .8em;margin:.6em 0}",
        "svg{max-width:100%;height:auto}",
    ]
)
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
SEVERITY_CLASS = {"critical": "crit", "high": "high", "medium": "medium", "low": "low"}
Columns = Sequence[tuple[str, str]]

PROVENANCE_COLUMNS: Columns = [
    ("edge", "Edge"),
    ("confidence", "Confidence"),
    ("event_name", "Event"),
    ("time", "Time"),
    ("actor", "Actor"),
    ("source_ip", "From"),
    ("origin", "Origin"),
]
FINDING_COLUMNS: Columns = [
    ("severity", "Severity"),
    ("check_id", "Check"),
    ("title", "Title"),
    ("resource", "Resource"),
    ("cis_ref", "CIS"),
    ("fix_hint", "Fix"),
]
ALERT_COLUMNS: Columns = [
    ("time", "Time"),
    ("severity", "Severity"),
    ("was", "Rule severity"),
    ("rule_id", "Rule"),
    ("title", "Detects"),
    ("actor", "Actor"),
    ("relations", "Paths"),
    ("otx_pulses", "OTX pulses"),
]
STEP_COLUMNS: Columns = [
    ("time", "Time"),
    ("operation", "Call"),
    ("tactic", "Tactic"),
    ("source_ip", "From"),
    ("rules", "Rules"),
]
TREND_COLUMNS: Columns = [
    ("scan", "Scan"),
    ("collected_at", "Collected"),
    ("findings", "Findings"),
    ("paths", "Paths"),
    ("top_score", "Top score"),
]
CHECK_COLUMNS: Columns = [("id", "Check"), ("name", "What"), ("status", "Result"), ("reason", "Why")]
BREAKDOWN_COLUMNS: Columns = [("factor", "Factor"), ("value", "Value"), ("meaning", "Meaning")]
RESCORE_COLUMNS: Columns = [
    ("path_id", "Path"),
    ("before", "Before"),
    ("after", "After"),
    ("T", "T"),
    ("O", "O"),
]


def e(value: Any) -> str:
    """Escape anything for HTML text or a quoted attribute."""
    return escape("" if value is None else str(value), quote=True)


def table(rows: Sequence[dict[str, Any]], columns: Columns, *, severity: str | None = None) -> str:
    if not rows:
        return '<p class="small">None.</p>'
    head = "".join(f"<th>{e(title)}</th>" for _, title in columns)
    body = []
    for row in rows:
        cells = []
        for key, _ in columns:
            value = row.get(key)
            css = f' class="{SEVERITY_CLASS.get(str(value), "")}"' if key == severity else ""
            cells.append(f"<td{css}>{e(value)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f"<table><tr>{head}</tr>{''.join(body)}</table>"


def cards(items: Sequence[tuple[str, Any]]) -> str:
    inner = "".join(f'<div class="card"><b>{e(v)}</b>{e(k)}</div>' for k, v in items)
    return f'<div class="cards">{inner}</div>'


def chain_svg(detail: dict[str, Any]) -> str:
    """The path as boxes joined by arrows. The cheapest fix is red and a conditional edge is dashed."""
    edges = detail["edges"]
    nodes = [edges[0]["from"], *(x["to"] for x in edges)] if edges else []
    box_w, gap, height = 150, 110, 70
    width = len(nodes) * box_w + max(0, len(nodes) - 1) * gap + 20
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height + 30}" role="img" '
        'aria-label="attack path">',
        '<defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">',
        '<path d="M0,0 L8,4 L0,8 z" fill="#57606a"/></marker></defs>',
    ]
    for i, node in enumerate(nodes):
        x = 10 + i * (box_w + gap)
        fill = "#e2f0fd" if i == 0 else "#fde2e2" if i == len(nodes) - 1 else "#f6f8fa"
        label = node if len(node) <= 22 else node[:21] + "…"
        svg.append(
            f'<rect x="{x}" y="20" width="{box_w}" height="{height - 20}" rx="8" fill="{fill}" '
            'stroke="#57606a"/>'
        )
        svg.append(
            f'<text x="{x + box_w / 2}" y="{20 + (height - 20) / 2 + 4}" text-anchor="middle" font-size="12" '
            f'font-family="monospace">{e(label)}</text>'
        )
    for i, edge in enumerate(edges):
        x1 = 10 + i * (box_w + gap) + box_w
        x2 = x1 + gap
        color = "#d62728" if edge["in_cheapest_cut"] else "#57606a"
        dash = ' stroke-dasharray="4 3"' if edge["conditional"] else ""
        label = edge["type"] + (f" {edge['key']}" if edge["key"] else "")
        svg.append(
            f'<line x1="{x1}" y1="45" x2="{x2 - 2}" y2="45" stroke="{color}" stroke-width="2"{dash} '
            'marker-end="url(#a)"/>'
        )
        svg.append(
            f'<text x="{(x1 + x2) / 2}" y="38" text-anchor="middle" font-size="10" fill="{color}" '
            f'font-family="monospace">{e(label[:18])}</text>'
        )
    svg.append("</svg>")
    return "".join(svg)


def _path(section: PathSection) -> str:
    d, prov, fix = section.detail, section.provenance, section.fix
    css = SEVERITY_CLASS.get(d["band"], "")
    out = [
        f"<h3>{e(d['path_id'])}: {e(d['route'])}</h3>",
        f'<p>Risk score <b class="{css}">{e(d["score"])} ({e(d["band"])})</b></p>',
        chain_svg(d),
        table(d["breakdown"], BREAKDOWN_COLUMNS),
        f'<p class="small">{e(d["formula"])}</p>',
        f"<p>Cheapest fix: {e('; '.join(d['cheapest_cut']) or 'no edge on this path can be removed')}</p>",
    ]
    if prov is not None:
        if not prov["available"]:
            out.append(
                '<p class="note">No provenance data for this scan: who made each edge possible is '
                "unknown.</p>"
            )
        else:
            born, by = prov["birth_time"] or "unknown", prov["completing_edge"] or "unknown"
            out.append(f"<p>Path born {e(born)}; completed by {e(by)}.</p>")
        out.append(table(prov["rows"], PROVENANCE_COLUMNS))
    if fix is not None:
        out.append("<h4>Verified fix</h4>")
        if fix["verified"] and fix["patch"]:
            ops = "\n".join(json.dumps(op, sort_keys=True) for op in fix["patch"]["ops"])
            out.append(f"<pre>{e(ops)}</pre>")
            out.append(table(fix["checks"], CHECK_COLUMNS))
        else:
            out.append(
                '<p class="note">No baseline fix passes the verifier for this path. A person must decide.</p>'
            )
            out.append(table(fix["tried"], [("patch_id", "Tried"), ("feedback", "Rejected because")]))
    return "\n".join(out)


DELIVERY_COLUMNS: Columns = [
    ("events", "Events"),
    ("runs", "Runs"),
    ("mttd_median", "MTTD median (s)"),
    ("mttd_p95", "MTTD p95 (s)"),
    ("mttr_median", "MTTR median (s)"),
]


def _delivery_rows(by_delivery: dict[str, Any]) -> list[dict[str, Any]]:
    names = {"regional": "Regional (EventBridge)", "global": "IAM and sign-in (polled)"}

    def number(stats: dict[str, float] | None, key: str) -> Any:
        return round(stats[key], 1) if stats else "-"

    return [
        {
            "events": names[kind],
            "runs": group["runs"],
            "mttd_median": number(group["mttd"], "median"),
            "mttd_p95": number(group["mttd"], "p95"),
            "mttr_median": number(group["mttr"], "median"),
        }
        for kind, group in by_delivery.items()
    ]


def _alerts(a: dict[str, Any]) -> list[str]:
    if not a.get("available"):
        return [f"<p>{e(a.get('reason', 'No events were supplied for this scan.'))}</p>"]
    out = [table(a["alerts"], ALERT_COLUMNS, severity="severity")]
    if a["paths"]:
        out.append("<h3>Paths re-scored by this activity</h3>" + table(a["paths"], RESCORE_COLUMNS))
    for s in a["sessions"]:
        tactics = ", ".join(s["tactics"]) or "unknown"
        origin = ", ".join(s["source_ips"]) or "-"
        walked = "; ".join(s["edges_walked"]) or "none"
        out.append(f"<h3>Session {e(s['principal'])}</h3>")
        out.append(
            f'<p class="small">Tactics: {e(tactics)}. From: {e(origin)}. Path edges walked: {e(walked)}.</p>'
        )
        out.append(table(s["steps"], STEP_COLUMNS))
    return out


def render_html(report: Report) -> str:
    o = report.overview
    sev, paths = o["findings_by_severity"], o["paths_by_severity"]
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        f"<title>PathTrace report: {e(report.scan)}</title><style>{CSS}</style></head><body>",
        "<h1>PathTrace report</h1>",
        f'<p class="small">Scan {e(report.scan)}, collected {e(o["collected_at"])}, {e(o["region"])}. '
        f"Generated {e(report.generated)}.</p>",
        "<h2>Summary</h2>",
        cards(
            [
                ("findings", o["findings"]),
                ("critical findings", sev["critical"]),
                ("attack paths", o["paths"]),
                ("critical paths", paths["critical"]),
                ("high paths", paths["high"]),
                ("conditional paths", o["conditional_paths"]),
            ]
        ),
    ]
    if len(o["trend"]) > 1:
        parts.append("<h3>Across scans</h3>" + table(o["trend"], TREND_COLUMNS))
    if o["spend"]:
        spend = o["spend"]
        parts.append(
            f"<p>Spend this month: {e(spend['month_to_date_usd'])} USD, {e(spend['percent'])}% of budget.</p>"
        )
    parts.append("<h2>Attack paths</h2>")
    if not report.paths:
        parts.append("<p>No attack path was found in this scan.</p>")
    parts += [_path(p) for p in report.paths]
    hidden = o["paths"] - len(report.paths)
    if hidden > 0:
        parts.append(
            f'<p class="small">{hidden} lower-risk paths are not shown. The dashboard lists them all.</p>'
        )

    parts.append("<h2>Findings by CIS area</h2>")
    areas = [{"area": k, "count": v} for k, v in sorted(report.findings["by_cis_area"].items())]
    parts.append(table(areas, [("area", "CIS area"), ("count", "Findings")]))
    parts.append(table(report.findings["rows"], FINDING_COLUMNS, severity="severity"))

    parts.append("<h2>Alerts and incidents</h2>")
    parts += _alerts(report.alerts)

    r = report.response
    if r.get("available") and r.get("mttr"):
        parts.append("<h2>Response</h2>")
        parts.append(
            cards(
                [
                    ("MTTD median s", round(r["mttd"]["median"], 1)),
                    ("MTTD p95 s", round(r["mttd"]["p95"], 1)),
                    ("MTTR median s", round(r["mttr"]["median"], 1)),
                    ("runs", len(r["runs"])),
                ]
            )
        )
        if len(r.get("by_delivery", {})) > 1:
            parts.append(
                '<p class="small">IAM and sign-in calls are recorded in us-east-1, where this account cannot '
                "run EventBridge, so they are found by polling and detected later. The two are shown "
                "separately.</p>" + table(_delivery_rows(r["by_delivery"]), DELIVERY_COLUMNS)
            )

    parts.append(
        "<h2>Limitations</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in report.limitations) + "</ul>"
    )
    if report.problems:
        parts.append(
            "<h3>Input problems</h3><ul>" + "".join(f"<li>{e(p)}</li>" for p in report.problems) + "</ul>"
        )
    parts.append("</body></html>")
    return "\n".join(parts)
