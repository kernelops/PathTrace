"""Hygiene: billable resources still alive and spend against budget (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    data = views.hygiene(ctx.ws)
    st.header("Hygiene")
    if not data["available"]:
        st.info("No hygiene.json in this workspace. The sweeper (`make sweep`) and Cost Explorer produce it.")
        return
    st.caption(f"Checked {data['checked_at'] or 'at an unknown time'}")
    spend = data["spend"]
    a, b, c = st.columns(3)
    a.metric("Billable resources alive", len(data["resources"]))
    b.metric("Their monthly cost (USD)", data["billable_now_usd"])
    if spend:
        c.metric(
            "Month to date (USD)", spend["month_to_date_usd"], f"{spend['percent']}% of {spend['budget_usd']}"
        )
        if spend["over_budget"]:
            st.error("Spend is over the budget.")
        st.caption(
            "AWS refreshes budget and cost data up to three times a day, so this figure can be hours old. "
            "Tearing the lab down after every session is the real protection."
        )
        st.subheader("Spend by service")
        st.bar_chart(spend["by_service"])
    if data["resources"]:
        st.warning("These resources cost money while they exist. Tear them down when the experiment is over.")
        st.dataframe(data["resources"], hide_index=True)
    else:
        st.success("The sweeper found nothing billable.")
