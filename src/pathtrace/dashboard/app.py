"""The PathTrace dashboard (phase S9, task S9.1). Run it with `make dashboard` or `pathtrace dashboard`.

    streamlit run src/pathtrace/dashboard/app.py

It works fully offline from a workspace folder (`dashboard/workspace.py`). The folder comes from the
environment variable `PATHTRACE_WORKSPACE`, and defaults to the demo data in `data/fixtures/demo`. The
dashboard reads with the read-only profile and never calls AWS. The one thing that can change an account is
Approve (and Undo) on the Response page, which needs an executor (`PATHTRACE_EXECUTOR`) and a one-time MFA
code, and is explained in `approvals.py`.
"""

import os
from pathlib import Path
from typing import Any

import streamlit as st

from pathtrace.dashboard import approvals, views
from pathtrace.dashboard.pages import PAGE_NAMES, PageContext, module_for
from pathtrace.dashboard.workspace import REPO, Workspace

DEMO = REPO / "data" / "fixtures" / "demo"


@st.cache_resource
def _open_workspace(root: str, code_version: str) -> Workspace:
    return Workspace(root)


def open_workspace(root: str) -> Workspace:
    """One workspace per folder, rebuilt when the dashboard's own code changes (so a pull or an edit while the
    dashboard runs can never leave an old Workspace object serving new pages)."""
    code = Path(__file__).parent
    version = ",".join(str(p.stat().st_mtime_ns) for p in sorted(code.glob("*.py")))
    return _open_workspace(root, version)


def approvals_for(ws: Workspace, scan: str) -> approvals.Approvals:
    """The approval gate for this session, built once. Its verifier is the current scan's."""
    if "approvals" not in st.session_state:
        spec = os.environ.get(approvals.ENV_VAR)
        try:
            bundle = approvals.load_executor(spec)
        except (ValueError, TypeError, ImportError, AttributeError) as exc:
            st.sidebar.error(f"Executor not loaded: {exc}")
            bundle = None
        st.session_state["approvals"] = approvals.Approvals(bundle)
    gate: approvals.Approvals = st.session_state["approvals"]

    def verify(patch: Any) -> Any:
        verifier = ws.verifier(scan)
        if patch.target_path not in {p.path_id for p in verifier.before_paths}:
            return None
        return verifier.run(patch)

    gate.verify = verify
    return gate


PAGE_ICONS = {
    "Overview": "📊",
    "Findings": "📋",
    "Attack paths": "🧭",
    "Provenance": "🕵️",
    "Response": "⚡",
    "Verification": "✅",
}
PATH_PAGES = ("Attack paths", "Provenance", "Verification")


def go_to(page: str | None = None, path_id: str | None = None) -> None:
    """Open another page or path from inside a page (a clicked row or node). Applied before the next run."""
    st.session_state["jump"] = (page, path_id)
    st.rerun()


def _apply_jump() -> None:
    """Widgets cannot be changed after they are drawn, so a jump is written into their state first."""
    jump = st.session_state.pop("jump", None)
    if jump:
        page, path_id = jump
        if page:
            st.session_state["page"] = page
        if path_id:
            st.session_state["path"] = path_id


def main() -> None:
    st.set_page_config(page_title="PathTrace", page_icon=":material/shield:", layout="wide")
    root = os.environ.get("PATHTRACE_WORKSPACE") or str(DEMO)
    ws = open_workspace(root)
    st.sidebar.title(":material/shield: PathTrace")
    st.sidebar.caption(f"Attack-path analysis for AWS  ·  workspace: {Path(root).name}")
    scans = ws.names()
    problems = views.problems(ws)
    if not scans:
        st.title("PathTrace")
        st.error(f"No scans found. Put snapshot files in {Path(root) / 'snapshots'}.")
        for line in problems:
            st.text(line)
        return
    _apply_jump()
    scan = st.sidebar.selectbox(
        "Scan", scans, index=len(scans) - 1
    )  # scans are oldest first: open the newest
    page = st.sidebar.radio(
        "Page", PAGE_NAMES, key="page", format_func=lambda name: f"{PAGE_ICONS.get(name, '')} {name}"
    )
    with st.spinner(
        "Building the attack graph for this scan. A real scan takes up to a minute the first time."
    ):
        paths = ws.scan(scan).paths
    labels = views.path_labels(ws, scan)
    path_id = None
    if paths and page in PATH_PAGES:
        if st.session_state.get("path") not in labels:
            st.session_state["path"] = paths[0].path_id
        path_id = st.sidebar.selectbox("Attack path", list(labels), key="path", format_func=labels.get)
        st.sidebar.caption(f"{path_id} · score out of 100")
    ctx = PageContext(ws, scan, path_id, approvals_for(ws, scan), st.session_state, go_to)
    with st.spinner(f"Loading {page}..."):
        module_for(page).render(st, ctx)
    # Some files are read only when their page opens, so list the problems after the page has run.
    for line in views.problems(ws):
        st.sidebar.warning(line)


main()
