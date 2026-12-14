"""Findings: the 25 posture checks with evidence, CIS area, severity and the fix hint (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    data = views.findings(ctx.ws, ctx.scan)
    st.header("Findings")
    st.caption(
        f"{len(data['rows'])} findings from {data['checks_run']} checks that ran on scan {data['scan']}."
    )
    chosen = st.multiselect(
        "Severity", ["critical", "high", "medium", "low"], default=["critical", "high", "medium", "low"]
    )
    rows = [r for r in data["rows"] if r["severity"] in chosen]
    st.dataframe(
        rows,
        hide_index=True,
        column_order=["severity", "check_id", "title", "resource", "cis_area", "cis_ref", "fix_hint"],
    )
    if rows:
        labels = [f"{r['check_id']}  {r['resource']}" for r in rows]
        pick = st.selectbox("Evidence for", labels)
        st.code(rows[labels.index(pick)]["evidence"], language="json")
    st.subheader("By CIS area")
    st.bar_chart(data["by_cis_area"])
    st.subheader("Every check")
    st.dataframe(data["catalogue"], hide_index=True)
    if data["skipped"]:
        st.subheader("Skipped: the snapshot lacks the data these checks need")
        st.dataframe(data["skipped"], hide_index=True)
