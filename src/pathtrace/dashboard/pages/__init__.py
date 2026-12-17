"""One file per dashboard page (phase S9, task S9.1).

Each module has `render(st, ctx)`. `st` is the `streamlit` module, passed in so that importing a page needs no
Streamlit (the tests that read the page content do not either). `ctx` is a `PageContext`: the workspace, the
scan and the path the sidebar has selected, and the approval gate.

A page lays out values from `pathtrace.dashboard.views`. It shows text from the account with `st.text`,
`st.code` and tables, never with `st.markdown` or `st.write`, which would interpret it.
"""

from dataclasses import dataclass
from typing import Any

from pathtrace.dashboard.approvals import Approvals
from pathtrace.dashboard.workspace import Workspace

PAGE_NAMES = (
    "Overview",
    "Findings",
    "Attack paths",
    "Provenance",
    "Response",
    "Verification",
)


@dataclass
class PageContext:
    ws: Workspace
    scan: str
    path_id: str | None
    approvals: Approvals
    state: Any  # st.session_state, for the few things a page remembers between clicks
    go_to: Any = None  # go_to(page=None, path_id=None): open another page or path (a clicked row or node)


def module_for(page: str) -> Any:
    from importlib import import_module

    return import_module("pathtrace.dashboard.pages." + page.lower().replace(" and ", "_").replace(" ", "_"))
