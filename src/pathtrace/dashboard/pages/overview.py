"""Overview: account posture, paths by severity, the trend across scans, spend (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    data = views.overview(ctx.ws, ctx.scan)
    st.header("Overview")
    st.caption(f"Scan {data['scan']}, collected {data['collected_at']}, {data['region']}")
    a, b, c, d = st.columns(4)
    a.metric("Findings", data["findings"])
    b.metric("Critical findings", data["findings_by_severity"]["critical"])
    c.metric("Attack paths", data["paths"])
    d.metric("Conditional paths", data["conditional_paths"])
    left, right = st.columns(2)
    with left:
        st.subheader("Findings by severity")
        st.bar_chart(data["findings_by_severity"])
    with right:
        st.subheader("Definite paths by severity")
        st.bar_chart(data["paths_by_severity"])
    if data["checks_skipped"]:
        st.warning(
            f"{data['checks_skipped']} of {data['checks_run'] + data['checks_skipped']} checks "
            "could not run on this snapshot."
        )
    for note in data["warnings"]:
        st.text(f"note: {note}")
    st.subheader("Highest-risk paths")
    st.dataframe(data["top_paths"], hide_index=True)
    st.subheader("Trend across scans")
    if len(data["trend"]) > 1:
        import pandas as pd

        trend = pd.DataFrame(data["trend"]).set_index("scan")
        st.line_chart(trend[["findings", "paths"]])
    st.dataframe(data["trend"], hide_index=True)
    st.subheader("Cost this month")
    if data["spend"]:
        st.metric(
            "Month to date (USD)",
            data["spend"]["month_to_date_usd"],
            f"{data['spend']['percent']}% of budget",
        )
    else:
        st.info("No hygiene.json in this workspace, so there is no spend to show.")
