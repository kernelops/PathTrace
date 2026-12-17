"""Findings: the 25 posture checks with evidence, CIS area, severity and the fix hint (plan section 14)."""

from typing import Any

from pathtrace.dashboard import charts, views

SEVERITY_MARKS = {"critical": "🔴 critical", "high": "🟠 high", "medium": "🟡 medium", "low": "🔵 low"}


def render(st: Any, ctx: Any) -> None:
    data = views.findings(ctx.ws, ctx.scan)
    st.header(":material/checklist: Findings")
    st.caption(
        f"{len(data['rows'])} findings from {data['checks_run']} CIS-aligned checks "
        f"that ran on scan {data['scan']}."
    )
    counts = {s: sum(r["severity"] == s for r in data["rows"]) for s in SEVERITY_MARKS}
    for column, (severity, count) in zip(st.columns(4), counts.items(), strict=True):
        column.metric(SEVERITY_MARKS[severity], count, border=True)
    chosen = st.multiselect(
        "Severity", ["critical", "high", "medium", "low"], default=["critical", "high", "medium", "low"]
    )
    rows = [r for r in data["rows"] if r["severity"] in chosen]
    st.dataframe(
        [{**r, "severity": SEVERITY_MARKS.get(r["severity"], r["severity"])} for r in rows],
        hide_index=True,
        column_order=["severity", "check_id", "title", "resource", "cis_area", "cis_ref", "fix_hint"],
        column_config={"fix_hint": st.column_config.TextColumn("fix", width="large")},
    )
    if rows:
        labels = [f"{r['check_id']}  {r['resource']}" for r in rows]
        with st.expander(":material/search: Evidence for one finding", expanded=False):
            pick = st.selectbox("Evidence for", labels)
            st.code(rows[labels.index(pick)]["evidence"], language="json")
    st.subheader("By CIS area")
    st.bar_chart(data["by_cis_area"], color=charts.KIND_COLOURS["network"], horizontal=True)
    st.subheader("Every check")
    st.dataframe(data["catalogue"], hide_index=True)
    if data["skipped"]:
        st.subheader("Skipped: the snapshot lacks the data these checks need")
        st.dataframe(data["skipped"], hide_index=True)
