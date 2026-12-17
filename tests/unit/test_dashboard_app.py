"""Every page renders from the demo workspace. Needs Streamlit (`pip install 'pathtrace[dashboard]'`)."""

import json
import shutil
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from pathtrace.dashboard.pages import PAGE_NAMES, module_for  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "src" / "pathtrace" / "dashboard" / "app.py"
DEMO = ROOT / "data" / "fixtures" / "demo"
SSH = "path-86003668"


@pytest.fixture(autouse=True)
def workspace(monkeypatch):
    monkeypatch.setenv("PATHTRACE_WORKSPACE", str(DEMO))
    monkeypatch.delenv("PATHTRACE_EXECUTOR", raising=False)


def start(page: str, scan: str = "vuln", path: str | None = None) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    at.sidebar.selectbox[0].set_value(scan).run()
    at.sidebar.radio[0].set_value(page).run()
    if path and len(at.sidebar.selectbox) > 1:
        at.sidebar.selectbox[1].set_value(path).run()
    return at


def graphs(at: AppTest) -> list:
    """The interactive graphs on the page (each is drawn in an iframe)."""
    return at.get("iframe")


def headers(at: AppTest) -> list[str]:
    return [h.value for h in at.header]


def all_text(at: AppTest) -> str:
    return " ".join(
        [
            *(t.value for t in at.text),
            *(m.value for m in at.markdown),
            *(i.value for i in at.info),
            *(w.value for w in at.warning),
            *(s.value for s in at.success),
            *(e.value for e in at.error),
            *(c.value for c in at.caption),
        ]
    )


@pytest.mark.parametrize("page", PAGE_NAMES)
def test_every_page_renders_for_the_vulnerable_lab_without_an_error(page):
    at = start(page)
    assert not at.exception, [e.value for e in at.exception]
    assert page.split()[0] in headers(at)[0]


@pytest.mark.parametrize("page", PAGE_NAMES)
@pytest.mark.parametrize("scan", ["nearmiss", "clean"])
def test_every_page_renders_for_the_labs_with_no_paths(page, scan):
    at = start(page, scan)
    assert not at.exception, [e.value for e in at.exception]


def test_there_are_six_pages_each_with_a_module():
    assert len(PAGE_NAMES) == 6
    for name in PAGE_NAMES:
        assert callable(module_for(name).render)


def test_the_overview_shows_the_counts_the_view_computes():
    at = start("Overview")
    metrics = {m.label: m.value for m in at.metric}
    assert (
        metrics["Findings"] == "16"
        and metrics["Attack paths"] == "24"
        and metrics["Critical findings"] == "2"
    )
    assert not at.exception and len(at.dataframe) == 2  # the top paths and the trend


def test_findings_can_be_filtered_by_severity():
    at = start("Findings")
    assert len(at.dataframe[0].value) == 16
    at.multiselect[0].set_value(["critical"]).run()
    assert len(at.dataframe[0].value) == 2 and not at.exception


def test_the_attack_paths_page_draws_the_path_and_proposes_a_verified_fix():
    at = start("Attack paths", path=SSH)
    assert len(at.dataframe[0].value) == 24
    assert {m.label: m.value for m in at.metric}["Risk score"] == "43.45"
    assert len(graphs(at)) == 2  # every path as one graph, and this path's chain
    at.button(key=f"propose-{SSH}").click().run()
    assert not at.exception
    assert any("passes the verifier" in s.value for s in at.success)
    assert at.json


def test_the_provenance_page_shows_the_timeline():
    at = start("Provenance", path=SSH)
    assert {m.label: m.value for m in at.metric}["Path born"].startswith("2026-12-02")
    assert any("confirmed" in t.value for t in at.text)


def test_provenance_says_when_there_is_none():
    at = start("Provenance", "nearmiss")
    assert any("no attack path" in i.value for i in at.info)


def test_the_response_page_shows_mttd_mttr_and_a_disabled_approve_without_an_executor():
    at = start("Response")
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["MTTD median"] == "3.5 s" and metrics["MTTR p95"] == "18.6 s"
    split = at.dataframe[0].value
    assert list(split["runs"]) == [5, 2] and "polled from us-east-1" in split["events"][1]
    assert any("cannot run EventBridge" in c.value for c in at.caption)
    approve = at.button(key="approve-run-2")
    assert approve.disabled
    assert any("No executor is connected" in w.value for w in at.warning)


def test_approving_through_the_page_needs_an_executor_the_patch_id_and_a_verified_patch(monkeypatch):
    monkeypatch.setenv("PATHTRACE_EXECUTOR", "demo")
    at = start("Response")
    assert not at.button(key="approve-run-2").disabled
    assert at.text_input(key="confirm-run-2").label == "Type pt-86003668-01 to confirm"
    assert at.text_input(key="confirm-run-2").proto.type == 0  # the patch id is shown as typed, not hidden
    assert any("Patch id: pt-86003668-01" in t.value for t in at.text)
    at.text_input(key="confirm-run-2").set_value("123456").run()
    at.button(key="approve-run-2").click().run()
    assert any("type the patch id" in e.value for e in at.error) and not at.success
    at.text_input(key="confirm-run-2").set_value("pt-86003668-01").run()
    at.button(key="approve-run-2").click().run()
    assert not at.exception
    assert any("Approved and applied" in s.value for s in at.success)
    assert any("approved run-2" in t.value for t in at.text)


def test_denying_and_undoing_through_the_page(monkeypatch):
    monkeypatch.setenv("PATHTRACE_EXECUTOR", "demo")
    at = start("Response")
    at.button(key="deny-run-2").click().run()
    assert any("Denied" in i.value for i in at.info)
    assert at.text_input(key="undo-confirm-run-4").label == "Type pt-auto-4 to confirm"
    at.text_input(key="undo-confirm-run-4").set_value("pt-auto-4").run()
    at.button(key="undo-run-4").click().run()
    assert any("Undone" in s.value for s in at.success) and not at.exception


def test_with_an_mfa_executor_the_page_asks_for_a_hidden_six_digit_code(monkeypatch):
    monkeypatch.setenv("PATHTRACE_EXECUTOR", "demo-mfa")
    at = start("Response")
    box = at.text_input(key="confirm-run-2")
    assert box.label == "MFA code to apply pt-86003668-01"
    assert box.proto.type == 1 and box.proto.max_chars == 6  # a hidden field, six characters
    box.set_value("12").run()
    at.button(key="approve-run-2").click().run()
    assert any("six digits" in e.value for e in at.error)
    at.text_input(key="confirm-run-2").set_value("123456").run()
    at.button(key="approve-run-2").click().run()
    assert any("Approved and applied" in s.value for s in at.success) and not at.exception


def test_the_verification_page_shows_checks_both_pictures_and_offers_the_bundle():
    at = start("Verification", path=SSH)
    assert any("passes the verifier" in s.value for s in at.success)
    assert len(at.dataframe[0].value) == 7 and len(graphs(at)) == 2  # before and after
    assert at.get("download_button")
    assert any("did not run offline" in c.value for c in at.caption)


def test_a_workspace_with_no_scans_says_where_to_put_them(tmp_path, monkeypatch):
    monkeypatch.setenv("PATHTRACE_WORKSPACE", str(tmp_path))
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    assert not at.exception and any("No scans found" in e.value for e in at.error)


def test_files_that_cannot_be_read_appear_in_the_sidebar_not_as_a_crash(tmp_path, monkeypatch):
    root = tmp_path / "ws"
    shutil.copytree(DEMO, root)
    (root / "responses.json").write_text("{nope", encoding="utf-8")
    monkeypatch.setenv("PATHTRACE_WORKSPACE", str(root))
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    at.sidebar.radio[0].set_value("Response").run()
    assert not at.exception and any("responses.json" in w.value for w in at.sidebar.warning)
    assert any("No responses.json" in i.value for i in at.info)


def test_text_from_the_account_is_shown_as_data_not_interpreted(tmp_path, monkeypatch):
    hostile = "<script>alert(1)</script> [click](http://evil.example) **bold**"
    root = tmp_path / "ws"
    shutil.copytree(DEMO, root)
    file = json.loads((root / "responses.json").read_text(encoding="utf-8"))
    file["runs"][0]["detail"] = hostile
    (root / "responses.json").write_text(json.dumps(file), encoding="utf-8")
    monkeypatch.setenv("PATHTRACE_WORKSPACE", str(root))
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    at.sidebar.radio[0].set_value("Response").run()
    assert not at.exception
    assert not any(hostile in m.value for m in at.markdown)  # never passed to a markdown renderer
    cells = [str(r) for d in at.dataframe for r in d.value.to_dict("records")]
    assert any(hostile in c for c in cells)  # only as a table cell


def test_the_pages_never_render_account_text_with_markdown():
    """st.markdown and st.write interpret their input, so the page modules must not call them."""
    import ast

    for name in PAGE_NAMES:
        tree = ast.parse(Path(module_for(name).__file__).read_text(encoding="utf-8"))
        called = {
            n.func.attr
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        }
        assert not called & {"markdown", "write", "html"}, name


def test_an_executor_built_from_a_reloaded_copy_of_the_class_still_loads(monkeypatch):
    """Streamlit reloads changed modules, so isinstance against the new class would refuse an old bundle."""
    import sys
    import types

    from pathtrace.dashboard import approvals

    class OldBundle:  # the same shape, but not the current ExecutorBundle class
        executor, authenticate, label, mfa_required = object(), staticmethod(lambda code: None), "old", True

    module = types.ModuleType("reloaded_bundle")
    module.make = OldBundle
    monkeypatch.setitem(sys.modules, "reloaded_bundle", module)
    assert approvals.load_executor("reloaded_bundle:make").label == "old"
    module.make = lambda: object()
    with pytest.raises(TypeError, match="ExecutorBundle"):
        approvals.load_executor("reloaded_bundle:make")


def test_the_page_menu_and_path_box_survive_a_code_edit_while_running(monkeypatch):
    """An edit to the dashboard's code while it is open must not leave an old Workspace serving new pages."""
    at = start("Verification", path=SSH)
    assert not at.exception
    (ROOT / "src" / "pathtrace" / "dashboard" / "workspace.py").touch()
    at.sidebar.radio[0].set_value("Attack paths").run()
    assert not at.exception
