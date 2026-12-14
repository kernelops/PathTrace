"""Alerts and incidents: rule hits joined to paths, OTX context, stitched sessions (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    data = views.alerts(ctx.ws, ctx.scan)
    st.header("Alerts and incidents")
    if not data["available"]:
        st.info(data["reason"])
        return
    st.caption(f"{len(data['alerts'])} alerts from {data['events']} events. OTX: {data['otx_mode']}.")
    if not data["alerts"]:
        st.success("No detection rule fired on these events.")
    st.dataframe(
        data["alerts"],
        hide_index=True,
        column_order=[
            "time",
            "severity",
            "was",
            "rule_id",
            "title",
            "technique",
            "actor",
            "relations",
            "otx_ip",
            "otx_pulses",
        ],
    )
    listed = [a for a in data["alerts"] if a["otx_names"]]
    if listed:
        st.subheader("Threat-intelligence context (third-party text, shown as data)")
        for alert in listed:
            st.text(f"{alert['rule_id']} {alert['otx_ip']}: {alert['otx_pulses']} pulses")
            st.dataframe([{"pulse": n} for n in alert["otx_names"]], hide_index=True)
    if data["paths"]:
        st.subheader("Paths re-scored by this activity")
        st.dataframe(data["paths"], hide_index=True)
    st.subheader("Sessions")
    for session in data["sessions"]:
        with st.expander(f"{session['principal']}  {session['start']}  ({len(session['steps'])} events)"):
            st.text("Tactics: " + (", ".join(session["tactics"]) or "unknown"))
            st.text("From: " + (", ".join(session["source_ips"]) or "-"))
            st.text("Path edges walked: " + ("; ".join(session["edges_walked"]) or "none"))
            st.dataframe(session["steps"], hide_index=True)
    if data["skipped"]:
        st.subheader("Rules that could not run (the context file lacks what they need)")
        st.dataframe(data["skipped"], hide_index=True)
