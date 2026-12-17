"""Overview: account posture, paths by severity, the riskiest paths, the trend across scans, spend (plan
section 14)."""

from typing import Any

from pathtrace.dashboard import charts, views


def render(st: Any, ctx: Any) -> None:
    data = views.overview(ctx.ws, ctx.scan)
    st.header(":material/dashboard: Overview")
    st.caption(f"Scan {data['scan']}  ·  collected {data['collected_at']}  ·  {data['region']}")
    a, b, c, d = st.columns(4)
    a.metric("Findings", data["findings"], border=True)
    b.metric("Critical findings", data["findings_by_severity"]["critical"], border=True)
    c.metric("Attack paths", data["paths"], border=True)
    d.metric("Conditional paths", data["conditional_paths"], border=True)
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.subheader("Findings by severity")
        st.altair_chart(charts.severity_bars(data["findings_by_severity"]), width="stretch")
    with right, st.container(border=True):
        st.subheader("Definite attack paths by severity")
        st.altair_chart(charts.severity_bars(data["paths_by_severity"]), width="stretch")
    if data["checks_skipped"]:
        st.warning(
            f"{data['checks_skipped']} of {data['checks_run'] + data['checks_skipped']} checks "
            "could not run on this snapshot."
        )
    for note in data["warnings"]:
        st.text(f"note: {note}")

    with st.container(border=True):
        st.subheader("Highest-risk paths")
        st.caption("Click a row to open the path.")
        event = st.dataframe(
            data["top_paths"],
            hide_index=True,
            on_select="rerun",
            selection_mode="single-row",
            key=f"top-{ctx.scan}",
            column_order=["route", "score", "band", "hops", "path_id"],
            column_config={
                "score": st.column_config.ProgressColumn("risk", min_value=0, max_value=100, format="%.1f")
            },
        )
        picked = getattr(getattr(event, "selection", None), "rows", None) or []
        if picked and ctx.go_to:
            ctx.state.pop(f"top-{ctx.scan}", None)
            ctx.go_to(page="Attack paths", path_id=data["top_paths"][picked[0]]["path_id"])

    with st.container(border=True):
        st.subheader("Trend across scans")
        if len(data["trend"]) > 1:
            import pandas as pd

            trend = pd.DataFrame(data["trend"]).set_index("scan")
            st.line_chart(trend[["findings", "paths"]])
        st.dataframe(data["trend"], hide_index=True)
    if data["spend"]:  # only when the workspace has hygiene.json (make sweep SPEND=1)
        st.metric(
            "Spend this month (USD)",
            data["spend"]["month_to_date_usd"],
            f"{data['spend']['percent']}% of budget",
            delta_color="inverse",
            border=True,
        )
