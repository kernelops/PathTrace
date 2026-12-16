"""The HTML and PDF reports: what they say, hostile account text, and a valid PDF."""

import re
import shutil
import zlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pathtrace.dashboard.workspace import Workspace
from pathtrace.report import FORMATS, build_report, render_html, render_pdf, write_reports
from pathtrace.report.html import e
from pathtrace.report.pdf import PAGE_H, PAGE_W, PdfDocument, clean, wrap

DEMO = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "demo"
WS = Workspace(DEMO)
NOW = datetime(2026, 12, 10, 9, 30, tzinfo=UTC)
SSH = "path-86003668"
HOSTILE = 'x<script>alert(1)</script>"onload="alert(2)'


def hostile_workspace(tmp_path: Path) -> Workspace:
    root = tmp_path / "ws"
    shutil.copytree(DEMO, root)
    for file in (root / "snapshots").glob("*.json"):
        text = file.read_text(encoding="utf-8")
        file.write_text(text.replace("pt-other-bucket", HOSTILE.replace('"', '\\"')), encoding="utf-8")
    return Workspace(root)


# ---------- what the report says ----------


def test_the_report_has_the_summary_top_paths_and_findings():
    report = build_report(WS, "vuln", now=NOW)
    assert report.scan == "vuln" and report.generated == "2026-12-10T09:30:00+00:00"
    assert report.overview["findings"] == 16 and report.overview["paths"] == 24
    assert len(report.paths) == 5
    assert [p.detail["score"] for p in report.paths] == sorted(
        (p.detail["score"] for p in report.paths), reverse=True
    )
    assert all(p.provenance is not None and p.fix is not None for p in report.paths)
    assert len(report.findings["rows"]) == 16


def test_top_limits_the_number_of_path_sections():
    assert len(build_report(WS, "vuln", top=2, now=NOW).paths) == 2
    assert build_report(WS, "vuln", top=0, now=NOW).paths == []


def test_the_limitations_name_what_this_scan_does_not_know():
    notes = " ".join(build_report(WS, "vuln", now=NOW).limitations)
    assert "7 of 25 posture checks could not run" in notes
    assert "replay set of 8 actions" in notes
    assert "V5 (policy lint) and V6" in notes
    assert "recorded fixtures" in notes and "OTX is crowd-sourced" in notes


def test_a_clean_scan_has_only_the_limitations_that_apply():
    report = build_report(WS, "clean", now=NOW)
    notes = " ".join(report.limitations)
    assert report.paths == []
    assert "7 of 25 posture checks" in notes
    for absent in ("replay set", "V5", "provenance", "OTX"):  # nothing to fix, no events: nothing is claimed
        assert absent not in notes


def test_the_report_without_events_says_alerts_were_not_available(tmp_path):
    root = tmp_path / "ws"
    shutil.copytree(DEMO, root, ignore=shutil.ignore_patterns("events", "otx"))
    report = build_report(Workspace(root), "vuln", now=NOW)
    notes = " ".join(report.limitations)
    assert not report.alerts.get("available") and "OTX" not in notes
    assert report.alerts["reason"] and e(report.alerts["reason"]) in render_html(report)


# ---------- HTML ----------


def test_the_html_report_is_self_contained():
    html = render_html(build_report(WS, "vuln", now=NOW))
    assert html.startswith("<!DOCTYPE html>") and "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "<script" not in html.lower() and "<a " not in html and "<iframe" not in html
    assert not re.search(r'(href|src)\s*=\s*"?https?:', html)
    assert "<svg" in html and SSH in html and "Generated 2026-12-10T09:30:00+00:00" in html


def test_the_html_report_shows_the_path_chain_and_the_cheapest_fix_in_red():
    html = render_html(build_report(WS, "vuln", now=NOW))
    assert "#d62728" in html and "marker-end" in html
    assert "Verified fix" in html and "Cheapest fix:" in html


def test_hostile_account_text_is_escaped_in_html(tmp_path):
    ws = hostile_workspace(tmp_path)
    report = build_report(ws, "vuln", now=NOW)
    html = render_html(report)
    assert "alert(1)" in html  # the text is shown ...
    assert "<script" not in html.lower() and "</script>" not in html  # ... but as text
    assert "&lt;script&gt;" in html
    assert 'onload="' not in html


@pytest.mark.parametrize("scan", ["vuln", "nearmiss", "clean"])
def test_every_demo_scan_renders_valid_looking_html(scan):
    html = render_html(build_report(WS, scan, now=NOW))
    assert html.count("<table") == html.count("</table>") and html.rstrip().endswith("</html>")
    assert html.count("<svg") == html.count("</svg>")


# ---------- PDF ----------


def check_structure(pdf: bytes) -> int:
    """Check the header, trailer and every cross-reference offset. Returns the number of objects."""
    assert pdf.startswith(b"%PDF-1.4\n") and pdf.endswith(b"%%EOF\n")
    start = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf).group(1))  # type: ignore[union-attr]
    assert pdf[start : start + 4] == b"xref"
    head = re.match(rb"xref\n0 (\d+)\n", pdf[start:])
    assert head is not None
    count = int(head.group(1))
    entries = pdf[start + head.end() : start + head.end() + 20 * count]
    rows = [entries[i : i + 20] for i in range(0, len(entries), 20)]
    assert rows[0] == b"0000000000 65535 f \n"
    for number, row in enumerate(rows[1:], 1):
        offset = int(row[:10])
        assert row[10:] == b" 00000 n \n"
        assert pdf[offset:].startswith(f"{number} 0 obj\n".encode())
        assert pdf[offset:].split(b"endobj", 1)[0].count(b"obj") == 1
    assert f"/Size {count}".encode() in pdf
    return count - 1


def page_texts(pdf: bytes) -> list[str]:
    streams = re.findall(rb"stream\n(.*?)\nendstream", pdf, re.S)
    return [zlib.decompress(s).decode("latin-1") for s in streams]


def test_the_pdf_has_a_valid_structure():
    pdf = render_pdf(build_report(WS, "vuln", now=NOW))
    objects = check_structure(pdf)
    pages = len(page_texts(pdf))
    assert pages >= 2 and objects == 4 + 2 * pages + 1
    assert f"/Count {pages}".encode() in pdf and b"/Title (PathTrace report: vuln)" in pdf
    assert b"/JS" not in pdf and b"/URI" not in pdf and b"/Launch" not in pdf and b"/OpenAction" not in pdf


def test_the_pdf_is_the_same_every_time_for_the_same_time():
    report = build_report(WS, "vuln", now=NOW)
    assert render_pdf(report) == render_pdf(report)


def test_the_pdf_text_has_the_summary_and_the_path():
    text = "\n".join(page_texts(render_pdf(build_report(WS, "vuln", now=NOW))))
    for expected in ("PathTrace report", "Summary", SSH, "Verified fix", "Limitations", "page 1 of"):
        assert expected in text


def test_the_pdf_parses_with_a_reader():
    pypdf = pytest.importorskip("pypdf")
    from io import BytesIO

    reader = pypdf.PdfReader(BytesIO(render_pdf(build_report(WS, "vuln", now=NOW))))
    assert len(reader.pages) >= 2
    text = "".join(page.extract_text() for page in reader.pages)
    assert SSH in text and "Limitations" in text
    assert reader.metadata is not None and reader.metadata.title == "PathTrace report: vuln"
    assert all(abs(float(p.mediabox.width) - PAGE_W) < 0.01 for p in reader.pages)
    assert abs(float(reader.pages[0].mediabox.height) - PAGE_H) < 0.01


def test_hostile_text_in_a_pdf_cannot_break_the_file(tmp_path):
    ws = hostile_workspace(tmp_path)
    pdf = render_pdf(build_report(ws, "vuln", now=NOW))
    check_structure(pdf)
    assert "alert\\(1\\)" in "\n".join(page_texts(pdf))


def test_parentheses_backslashes_and_other_scripts_are_safe_in_a_pdf():
    doc = PdfDocument("t (1) \\ \u4e2d", footer="f)(")
    doc.add("body", "close ) open ( back \\ cjk \u4e2d\u6587 bell \x07 nul \x00 tab\tend")
    pdf = doc.render()
    check_structure(pdf)
    text = page_texts(pdf)[0]
    assert "\\)" in text and "\\(" in text and "\\\\" in text
    assert "??" in text and "\x07" not in text and "\x00" not in text and "tab    end" in text


def test_a_long_document_is_split_over_pages_and_numbered():
    doc = PdfDocument("long", footer="doc")
    for i in range(300):
        doc.add("body", f"line {i}")
    doc.add("h2", "Heading")
    pdf = doc.render()
    check_structure(pdf)
    texts = page_texts(pdf)
    assert len(texts) >= 4
    assert f"doc  page {len(texts)} of {len(texts)}" in texts[-1] and "doc  page 1 of" in texts[0]
    assert all("line" in t or "Heading" in t for t in texts)


def test_an_empty_document_still_makes_one_page():
    pdf = PdfDocument("empty").render()
    check_structure(pdf)
    assert len(page_texts(pdf)) == 1


def test_a_table_wraps_a_wide_cell_inside_its_column():
    doc = PdfDocument("t")
    doc.table([["a" * 25, "short"]], ["Left", "Right"], [10, 8])
    lines = [text for _, text in doc.items]
    assert lines[0] == "Left       Right"
    assert lines[1:] == ["a" * 10 + " short", "a" * 10, "aaaaa"]
    empty = PdfDocument("t")
    empty.table([], ["x"], [5])
    assert empty.items == [("small", "None.")]


# ---------- wrap and clean ----------


def test_wrap_breaks_at_spaces_cuts_long_words_and_keeps_indent():
    assert wrap("aaa bbb ccc", 8) == ["aaa bbb", "ccc"]
    assert wrap("x" * 20, 8) == ["xxxxxxxx", "xxxxxxxx", "xxxx"]
    assert wrap("  indented text that is long enough", 14) == [
        "  indented",
        "  text that is",
        "  long enough",
    ]
    assert wrap("a\nb", 10) == ["a", "b"] and wrap("", 10) == [""]
    assert all(len(line) <= 8 for line in wrap("word " * 30 + "y" * 40, 8))


def test_clean_keeps_latin1_and_replaces_the_rest():
    assert clean("cafÃ© Ã¼") == "cafÃ© Ã¼"
    assert clean("a\u2192b") == "a?b"
    assert clean("a\x00b\x07c\x1bd\x7fe") == "abcde"
    assert clean("a\tb") == "a    b" and clean("a\nb") == "a\nb"


# ---------- write_reports ----------


@pytest.mark.parametrize("scan", ["vuln", "nearmiss", "clean"])
def test_write_reports_writes_both_formats_for_a_scan(tmp_path, scan):
    written = write_reports(WS, tmp_path / "out", scans=[scan], now=NOW)
    assert [p.name for p in written] == [f"{scan}.html", f"{scan}.pdf"]
    check_structure((tmp_path / "out" / f"{scan}.pdf").read_bytes())
    assert (tmp_path / "out" / f"{scan}.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_write_reports_defaults_to_every_scan_and_one_format_on_request(tmp_path):
    assert len(write_reports(WS, tmp_path / "a", now=NOW)) == 2 * len(WS.names())
    only = write_reports(WS, tmp_path / "b", formats=("html",), now=NOW)
    assert {p.suffix for p in only} == {".html"} and len(only) == len(WS.names())
    assert FORMATS == ("html", "pdf")


def test_write_reports_is_deterministic_for_a_fixed_time(tmp_path):
    one = write_reports(WS, tmp_path / "1", scans=["vuln"], now=NOW)
    two = write_reports(WS, tmp_path / "2", scans=["vuln"], now=NOW)
    assert [p.read_bytes() for p in one] == [p.read_bytes() for p in two]


def test_an_unknown_format_is_an_error_and_writes_nothing(tmp_path):
    with pytest.raises(ValueError, match="unknown report format: docx"):
        write_reports(WS, tmp_path / "out", formats=("html", "docx"))
    assert not (tmp_path / "out").exists()


# ---------- what the Free-plan account adds to a report ----------


def test_the_limitations_say_that_organisation_policies_are_not_modelled():
    for scan in ("vuln", "nearmiss", "clean"):
        notes = " ".join(build_report(WS, scan, now=NOW).limitations)
        assert "Service control policies and resource control policies are not modelled" in notes


def test_a_report_with_a_security_group_fix_says_aws_has_no_second_opinion_on_it():
    notes = " ".join(build_report(WS, "vuln", now=NOW).limitations)
    assert "no second opinion on security-group fixes" in notes and "Reachability Analyzer" in notes


def test_a_report_with_alerts_from_iam_rules_says_they_were_found_by_polling():
    report = build_report(WS, "vuln", now=NOW)
    notes = " ".join(report.limitations)
    assert {a["rule_id"] for a in report.alerts["alerts"]} == {"PT-D03", "PT-D10"}  # D10 is fed by polling
    assert "polling CloudTrail" in notes and "PT-D10" in notes and "reported separately" in notes
    assert "PT-D03" not in notes.split("polling CloudTrail")[0].split("Alerts for IAM calls")[-1]
    clean = " ".join(build_report(WS, "clean", now=NOW).limitations)
    assert "polling CloudTrail" not in clean  # no alerts for this scan, so nothing to say


def test_the_html_response_section_shows_regional_and_polled_events_apart():
    html = render_html(build_report(WS, "vuln", now=NOW))
    assert "Regional (EventBridge)" in html and "IAM and sign-in (polled)" in html
    assert "<script" not in html.lower()
