"""HTML/PDF report generator (S9).

Phase S9 (Suneesh): `build.py` gathers what a report says, `html.py` and `pdf.py` write it. `write_reports`
writes one report per scan in whichever formats are asked for. There is no ASFF export to Security Hub: the
Free plan does not allow Security Hub (docs/aws-account-notes.md).
"""

from datetime import datetime
from pathlib import Path

from pathtrace.dashboard.workspace import Workspace
from pathtrace.report.build import DEFAULT_TOP, Report, build_report
from pathtrace.report.html import render_html
from pathtrace.report.pdf import render_pdf

FORMATS = ("html", "pdf")


def write_reports(
    ws: Workspace,
    out_dir: str | Path,
    *,
    scans: list[str] | None = None,
    formats: tuple[str, ...] = FORMATS,
    top: int = DEFAULT_TOP,
    now: datetime | None = None,
) -> list[Path]:
    """One file per scan and format, named `<scan>.html` and `<scan>.pdf`. Returns the paths written."""
    unknown = set(formats) - set(FORMATS)
    if unknown:
        raise ValueError(f"unknown report format: {', '.join(sorted(unknown))}")
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in scans or ws.names():
        report = build_report(ws, name, top=top, now=now)
        if "html" in formats:
            target = folder / f"{name}.html"
            target.write_text(render_html(report), encoding="utf-8", newline="\n")
            written.append(target)
        if "pdf" in formats:
            target = folder / f"{name}.pdf"
            target.write_bytes(render_pdf(report))
            written.append(target)
    return written


__all__ = ["DEFAULT_TOP", "FORMATS", "Report", "build_report", "render_html", "render_pdf", "write_reports"]
