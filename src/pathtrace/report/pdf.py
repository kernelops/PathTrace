"""The PDF report, with no dependency (phase S9, task S9.2).

A small writer for text documents: A4 pages, the built-in Courier fonts (so every character has the same
width and wrapping is exact), headings in bold, compressed page streams, and a correct cross-reference
table. Built-in fonts cover Latin-1 only; any other character is written as `?`, and control characters are
dropped, so text from the account cannot break the file or carry anything but its letters. There are no
links, images or scripts.

It is deliberately plain. For a report with colour and the path diagrams, open the HTML report and print it
to PDF; this one is for a file that can be attached, archived and read anywhere.
"""

import json
import re
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal

from pathtrace.report.build import PathSection, Report

PAGE_W, PAGE_H, MARGIN = 595.28, 841.89, 48.0
CHAR_W = 0.6  # Courier: 600 units per 1000 em
STYLES = {
    "h1": (16.0, "F2"),
    "h2": (12.0, "F2"),
    "h3": (10.0, "F2"),
    "body": (9.0, "F1"),
    "small": (8.0, "F1"),
}
Style = Literal["h1", "h2", "h3", "body", "small"]
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(text: str) -> str:
    """Printable Latin-1 text: tabs become spaces, other control characters go, the rest becomes `?`."""
    text = _CONTROL.sub("", text.replace("\t", "    "))
    return text.encode("latin-1", "replace").decode("latin-1")


def _escape(text: str) -> bytes:
    return text.encode("latin-1").replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def wrap(text: str, width: int) -> list[str]:
    """Break text at spaces to at most `width` characters. A long word is cut. Indentation is kept."""
    lines: list[str] = []
    for raw in clean(text).split("\n"):
        lead = len(raw) - len(raw.lstrip(" "))
        room = max(8, width - lead)
        line = ""
        for word in raw.strip(" ").split(" "):
            candidate = f"{line} {word}" if line else word
            if len(candidate) <= room:
                line = candidate
                continue
            if line:
                lines.append(" " * lead + line)
                line = ""
            while len(word) > room:
                lines.append(" " * lead + word[:room])
                word = word[room:]
            line = word
        lines.append(" " * lead + line)
    return lines


class PdfDocument:
    def __init__(self, title: str, footer: str = "", created: datetime | None = None) -> None:
        self.title = clean(title)
        self.footer = clean(footer)
        self.created = created or datetime.now(UTC)
        self.items: list[tuple[Style, str]] = []

    def add(self, style: Style, text: str) -> None:
        self.items.append((style, text))

    def gap(self) -> None:
        self.items.append(("body", ""))

    def table(self, rows: Sequence[Sequence[object]], headers: Sequence[str], widths: Sequence[int]) -> None:
        """A table in fixed-width columns. A cell wider than its column wraps within it."""
        if not rows:
            self.add("small", "None.")
            return

        def line(cells: Sequence[object]) -> list[str]:
            wrapped = [wrap(str(c), w) for c, w in zip(cells, widths, strict=True)]
            height = max(len(w) for w in wrapped)
            return [
                " ".join(
                    (w[i] if i < len(w) else "").ljust(width)
                    for w, width in zip(wrapped, widths, strict=True)
                ).rstrip()
                for i in range(height)
            ]

        for text in line(headers):
            self.add("h3", text)
        for row in rows:
            for text in line(row):
                self.add("small", text)

    # ---------- layout and writing ----------

    def _pages(self) -> list[list[tuple[Style, str]]]:
        usable = PAGE_H - 2 * MARGIN - 14
        pages: list[list[tuple[Style, str]]] = [[]]
        used = 0.0
        for style, text in self.items:
            size = STYLES[style][0]
            width = int((PAGE_W - 2 * MARGIN) / (size * CHAR_W))
            before = size * 0.8 if style in ("h1", "h2") and pages[-1] else 0.0
            for piece in wrap(text, width) if text else [""]:
                step = size * 1.3 + before
                if used + step > usable and pages[-1]:
                    pages.append([])
                    used = 0.0
                    step -= before
                pages[-1].append((style, piece))
                used += step
                before = 0.0
        return pages

    def render(self) -> bytes:
        pages = self._pages()
        objects: list[bytes] = []

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        add(b"<< /Type /Catalog /Pages 2 0 R >>")  # 1
        kids = " ".join(f"{5 + 2 * i} 0 R" for i in range(len(pages)))
        add(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())  # 2
        add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")  # 3
        add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>")  # 4
        for number, page in enumerate(pages, 1):
            content = self._content(page, number, len(pages))
            stream = zlib.compress(content, 9)
            page_obj = len(objects) + 1
            add(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {page_obj + 1} 0 R >>".encode()
            )
            add(
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode()
                + stream
                + b"\nendstream"
            )
        stamp = self.created.strftime("D:%Y%m%d%H%M%SZ")
        info = add(
            b"<< /Title ("
            + _escape(self.title)
            + b") /Producer (PathTrace) /CreationDate ("
            + stamp.encode()
            + b") >>"
        )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n".encode() + b"0000000000 65535 f \n"
        for offset in offsets:
            out += f"{offset:010d} 00000 n \n".encode()
        trailer = f"<< /Size {len(objects) + 1} /Root 1 0 R /Info {info} 0 R >>"
        out += f"trailer\n{trailer}\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)

    def _content(self, page: list[tuple[Style, str]], number: int, total: int) -> bytes:
        ops = bytearray()
        y = PAGE_H - MARGIN
        for style, text in page:
            size, font = STYLES[style]
            y -= size * 1.3
            if text:
                ops += f"BT /{font} {size} Tf {MARGIN} {y:.2f} Td (".encode() + _escape(text) + b") Tj ET\n"
        footer = f"{self.footer}  page {number} of {total}".strip()
        ops += f"BT /F1 7 Tf {MARGIN} {MARGIN / 2:.2f} Td (".encode() + _escape(footer) + b") Tj ET\n"
        return bytes(ops)


def _summary(doc: PdfDocument, report: Report) -> None:
    o = report.overview
    sev, paths = o["findings_by_severity"], o["paths_by_severity"]
    doc.add("h1", "PathTrace report")
    doc.add(
        "small",
        f"Scan {report.scan}, collected {o['collected_at']}, {o['region']}. Generated {report.generated}.",
    )
    doc.add("h2", "Summary")
    by_sev = ", ".join(f"{name} {sev[name]}" for name in ("critical", "high", "medium", "low"))
    doc.add("body", f"Findings: {o['findings']} ({by_sev}).")
    by_band = ", ".join(f"{name} {paths[name]}" for name in ("critical", "high", "medium", "low"))
    doc.add("body", f"Attack paths: {o['paths']} ({by_band}), plus {o['conditional_paths']} conditional.")
    if len(o["trend"]) > 1:
        doc.add("h3", "Across scans")
        rows = [
            [t["scan"], t["collected_at"][:10], t["findings"], t["paths"], t["top_score"]] for t in o["trend"]
        ]
        doc.table(rows, ["Scan", "Collected", "Findings", "Paths", "Top"], [12, 12, 9, 6, 6])
    if o["spend"]:
        spend = o["spend"]
        doc.add("body", f"Spend this month: {spend['month_to_date_usd']} USD, {spend['percent']}% of budget.")


def _path(doc: PdfDocument, section: PathSection) -> None:
    d, prov, fix = section.detail, section.provenance, section.fix
    doc.gap()
    doc.add("h3", f"{d['path_id']}: {d['route']}")
    doc.add("body", f"Risk score {d['score']} ({d['band']}).")
    doc.add("small", d["formula"])
    for edge in d["edges"]:
        key = f" {edge['key']}" if edge["key"] else ""
        mark = "  <- cheapest fix" if edge["in_cheapest_cut"] else ""
        doc.add("body", f"  {edge['type']}{key}: {edge['from']} -> {edge['to']}{mark}")
    if prov is not None:
        if not prov["available"]:
            doc.add("small", "No provenance data for this scan: who made each edge possible is unknown.")
        else:
            born, by = prov["birth_time"] or "unknown", prov["completing_edge"] or "unknown"
            doc.add("small", f"Born {born}; completed by {by}.")
            rows = [[r["edge"], r["confidence"], r["actor"], r["origin"]] for r in prov["rows"]]
            doc.table(rows, ["Edge", "Confidence", "Actor", "Origin"], [44, 11, 24, 8])
    if fix is not None:
        if fix["verified"] and fix["patch"]:
            doc.add("h3", "Verified fix")
            for op in fix["patch"]["ops"]:
                doc.add("small", json.dumps(op, sort_keys=True))
            doc.add("small", "Checks: " + "  ".join(f"{c['id']} {c['status']}" for c in fix["checks"]))
        else:
            doc.add("small", "No baseline fix passes the verifier for this path. A person must decide.")


def render_pdf(report: Report) -> bytes:
    """The report as a PDF."""
    doc = PdfDocument(
        f"PathTrace report: {report.scan}",
        footer=f"PathTrace report, scan {report.scan}",
        created=datetime.fromisoformat(report.generated),
    )
    _summary(doc, report)
    doc.add("h2", "Attack paths")
    if not report.paths:
        doc.add("body", "No attack path was found in this scan.")
    for section in report.paths:
        _path(doc, section)

    doc.add("h2", "Findings by CIS area")
    doc.table(
        [[k, v] for k, v in sorted(report.findings["by_cis_area"].items())], ["CIS area", "Findings"], [50, 9]
    )
    doc.gap()
    rows = [[r["severity"], r["check_id"], r["title"], r["resource"]] for r in report.findings["rows"]]
    doc.table(rows, ["Severity", "Check", "Title", "Resource"], [9, 6, 40, 36])

    doc.add("h2", "Alerts and incidents")
    a = report.alerts
    if not a.get("available"):
        doc.add("body", str(a.get("reason", "No events were supplied for this scan.")))
    else:
        rows = [
            [x["time"][:19], x["severity"], x["rule_id"], x["title"], "; ".join(x["relations"])]
            for x in a["alerts"]
        ]
        doc.table(rows, ["Time", "Severity", "Rule", "Detects", "Paths"], [19, 9, 7, 30, 24])
        for change in a["paths"]:
            doc.add("body", f"  {change['path_id']} re-scored {change['before']} -> {change['after']}")

    doc.add("h2", "Limitations")
    for note in report.limitations:
        doc.add("body", f"- {note}")
    for problem in report.problems:
        doc.add("small", f"input problem: {problem}")
    return doc.render()
