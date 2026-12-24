"""`pathtrace report` and `pathtrace dashboard`. The dashboard test mocks the process; nothing is started."""

from pathlib import Path

import pytest

from pathtrace.cli import main
from tests.unit.remediation_cases import REPLAY_FILE

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
P1 = ROOT / "data" / "fixtures" / "handmade" / "p1.json"


# ---------- report ----------


def test_report_writes_html_and_pdf_for_each_scan_in_a_workspace(tmp_path, capsys):
    assert main(["report", "--workspace", str(DEMO), "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["clean.html", "clean.pdf", "nearmiss.html", "nearmiss.pdf", "vuln.html", "vuln.pdf"]
    assert out.count("Wrote ") == 6 and str(tmp_path / "vuln.pdf") in out
    assert (tmp_path / "vuln.pdf").read_bytes().startswith(b"%PDF-1.4")


def test_report_defaults_to_the_demo_workspace_and_can_pick_formats_and_top(tmp_path, capsys):
    assert main(["report", "--out", str(tmp_path), "--formats", "html", "--top", "1"]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ["clean.html", "nearmiss.html", "vuln.html"]
    html = (tmp_path / "vuln.html").read_text(encoding="utf-8")
    assert html.count("<h3>path-") == 1
    assert capsys.readouterr().out.count("Wrote ") == 3


def test_report_from_one_snapshot_file(tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["report", "--from", str(P1), "--out", str(out), "--replay", str(REPLAY_FILE)]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["p1.html", "p1.pdf"]
    assert "path-86003668" in (out / "p1.html").read_text(encoding="utf-8")
    assert "Wrote" in capsys.readouterr().out


@pytest.mark.parametrize(
    "extra, message",
    [
        (["--formats", "docx"], "unknown report format"),
        (["--workspace", "no-such-folder"], "no scans"),
        (["--from", "no-such.json"], "pathtrace: error"),
    ],
)
def test_report_reports_bad_input_with_exit_code_2(tmp_path, capsys, extra, message):
    code = main(["report", "--out", str(tmp_path / "out"), *extra])
    err = capsys.readouterr().err
    assert code == 2 and "pathtrace: error" in err and message in err


def test_report_error_text_cannot_carry_control_characters(tmp_path, capsys):
    assert main(["report", "--workspace", str(tmp_path / "x\x1b[31m"), "--out", str(tmp_path / "o")]) == 2
    assert "\x1b" not in capsys.readouterr().err
