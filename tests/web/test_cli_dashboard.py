"""`pathtrace dashboard`: the web UI by default, Streamlit with --legacy. Nothing is started."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")

from pathtrace.cli import main  # noqa: E402
from pathtrace.web import serve  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _no_subprocess(monkeypatch) -> list:
    started: list = []
    monkeypatch.setattr(subprocess, "call", lambda *a, **k: started.append(a) or 0)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a))
    return started


def test_default_serves_the_web_ui_in_process_on_8501(monkeypatch, tmp_path, capsys):
    started = _no_subprocess(monkeypatch)
    seen: dict = {}
    monkeypatch.setattr(serve, "ui_built", lambda static_dir=None: True)
    monkeypatch.setattr(
        serve, "run", lambda workspace, port=0, **kw: seen.update(workspace=workspace, port=port)
    )
    assert main(["dashboard", "--workspace", str(tmp_path)]) == 0
    assert seen == {"workspace": tmp_path.resolve(), "port": 8501}
    assert started == []
    capsys.readouterr()


def test_default_workspace_is_the_demo_data_and_port_can_be_chosen(monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(serve, "ui_built", lambda static_dir=None: True)
    monkeypatch.setattr(
        serve, "run", lambda workspace, port=0, **kw: seen.update(workspace=workspace, port=port)
    )
    assert main(["dashboard", "--port", "8765"]) == 0
    assert seen["workspace"] == ROOT / "data" / "fixtures" / "demo" and seen["port"] == 8765


def test_missing_build_exits_2_and_says_how_to_build(monkeypatch, capsys):
    monkeypatch.setattr(serve, "ui_built", lambda static_dir=None: False)
    monkeypatch.setattr(serve, "run", lambda *a, **k: pytest.fail("must not serve without a build"))
    assert main(["dashboard"]) == 2
    err = capsys.readouterr().err
    assert "make ui-build" in err and "--legacy" in err


def test_missing_workspace_and_busy_port_exit_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(serve, "ui_built", lambda static_dir=None: True)
    assert main(["dashboard", "--workspace", str(tmp_path / "nope")]) == 2
    assert "not found" in capsys.readouterr().err

    def busy(workspace, port=0, **kw):
        raise serve.ServeError("port 8501 on 127.0.0.1 is not available")

    monkeypatch.setattr(serve, "run", busy)
    assert main(["dashboard", "--workspace", str(tmp_path)]) == 2
    assert "not available" in capsys.readouterr().err


def test_missing_starlette_or_uvicorn_says_what_to_install(monkeypatch, capsys):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert main(["dashboard"]) == 2
    assert "pathtrace[dashboard]" in capsys.readouterr().err


def test_legacy_starts_streamlit_and_not_the_web_server(monkeypatch, tmp_path):
    seen: dict = {}
    monkeypatch.setattr(serve, "run", lambda *a, **k: pytest.fail("--legacy must not start the web server"))
    monkeypatch.setattr(
        subprocess, "call", lambda command, env=None, cwd=None: seen.update(command=command) or 0
    )
    assert main(["dashboard", "--legacy", "--workspace", str(tmp_path)]) == 0
    assert seen["command"][:4] == [sys.executable, "-m", "streamlit", "run"]


def test_makefile_dashboard_target_runs_pathtrace_dashboard():
    text = (ROOT / "Makefile").read_text(encoding="utf-8")
    lines = text.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("dashboard:"))
    assert lines[at + 1].strip() == "pathtrace dashboard"
    for target in ("ui-install", "ui-build", "ui-dev", "ui-check"):
        assert any(line.startswith(f"{target}:") and "## " in line for line in lines)
    assert "PATHTRACE_EXECUTOR=pathtrace.patch.live_bundle:live_bundle pathtrace dashboard" in text
