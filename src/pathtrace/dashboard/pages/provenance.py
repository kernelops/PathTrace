"""Provenance: who made each edge of a path true, and when (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    st.header("Provenance")
    scan = ctx.ws.scan(ctx.scan)
    if not scan.paths:
        st.info("This scan has no attack path, so there is nothing to trace.")
        return
    data = views.provenance(ctx.ws, ctx.scan, ctx.path_id or scan.paths[0].path_id)
    if data is None:
        st.error("That path is not in this scan.")
        return
    if not data["available"]:
        st.info(
            f"No provenance/{ctx.scan}.json in this workspace (written by phase N5). "
            "Every edge is shown as unknown."
        )
    a, b, c = st.columns(3)
    a.metric("Path born", data["birth_time"] or "unknown")
    b.metric("Completed by", data["completing_edge"] or "unknown")
    c.metric("Manual changes to managed resources", "yes" if data["drift"] else "no")
    st.dataframe(data["rows"], hide_index=True)
    st.text("Confidence: " + ", ".join(f"{k} {v}" for k, v in data["confidence"].items()))
    st.text("Origin: " + ", ".join(f"{k} {v}" for k, v in data["origins"].items()))
