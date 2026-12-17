"""Response: pipeline runs, the approval queue, MTTD and MTTR, undo (plan sections 12 and 14)."""

import json
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.approvals import ApprovalError

DELIVERY_LABEL = {
    "regional": "Regional events (EventBridge)",
    "global": "IAM and sign-in events (polled from us-east-1)",
}


def _seconds(stats: dict[str, float] | None, key: str) -> str:
    return f"{stats[key]:.1f} s" if stats else "-"


def _confirmation(st: Any, ctx: Any, label: str, key: str) -> str:
    """The box where a person confirms: a hidden MFA code, or the patch id typed out."""
    if ctx.approvals.mfa_required:
        return str(st.text_input(label, type="password", max_chars=6, key=key))
    return str(st.text_input(label, max_chars=64, key=key))


def render(st: Any, ctx: Any) -> None:
    data = views.response(ctx.ws)
    st.header(":material/bolt: Response")
    if not data["available"]:
        st.info("No responses.json in this workspace. The response plane (phase N6) writes it.")
        return
    a, b, c, d = st.columns(4)
    a.metric("MTTD median", _seconds(data["mttd"], "median"), border=True)
    b.metric("MTTD p95", _seconds(data["mttd"], "p95"), border=True)
    c.metric("MTTR median", _seconds(data["mttr"], "median"), border=True)
    d.metric("MTTR p95", _seconds(data["mttr"], "p95"), border=True)
    if data["slowest_step"]:
        st.text(
            f"Slowest step: {data['slowest_step']['step']} (median {data['slowest_step']['median_s']:.1f} s)"
        )
    if data["by_delivery"]:
        st.caption(
            "IAM, global STS and console sign-in calls are recorded in us-east-1, where this account "
            "cannot run EventBridge, so they are found by polling CloudTrail and are detected later. "
            "The two are reported separately."
        )
        st.dataframe(
            [
                {
                    "events": DELIVERY_LABEL[kind],
                    "runs": group["runs"],
                    "MTTD median (s)": round(group["mttd"]["median"], 1) if group["mttd"] else None,
                    "MTTD p95 (s)": round(group["mttd"]["p95"], 1) if group["mttd"] else None,
                    "MTTR median (s)": round(group["mttr"]["median"], 1) if group["mttr"] else None,
                    "MTTR p95 (s)": round(group["mttr"]["p95"], 1) if group["mttr"] else None,
                }
                for kind, group in data["by_delivery"].items()
            ],
            hide_index=True,
        )
    st.caption("MTTD: time from the change to the alert. MTTR: time from the change to the verified fix.")
    st.subheader("Runs")
    status = {**{r["run_id"]: r["status"] for r in data["runs"]}, **ctx.approvals.status}
    marks = {
        "done": "✅ done",
        "approved": "✅ approved",
        "undone": "↩️ undone",
        "denied": "⛔ denied",
        "failed": "❌ failed",
        "awaiting_approval": "⏳ awaiting approval",
    }
    st.dataframe(
        [{**r, "status": marks.get(status[r["run_id"]], status[r["run_id"]])} for r in data["runs"]],
        hide_index=True,
    )

    st.subheader("Waiting for approval")
    runs = {r.run_id: r for r in ctx.ws.responses().runs}  # type: ignore[union-attr]
    waiting = [q for q in data["queue"] if q["run_id"] not in ctx.approvals.status]
    if not waiting:
        st.success("Nothing is waiting for approval.")
    if waiting and not ctx.approvals.enabled:
        st.warning(ctx.approvals.why_disabled)
    for item in waiting:
        with st.expander(f"{item['run_id']}  {item['rule_id']}  {item['action']}  {item['resource']}"):
            st.code(json.dumps(item["patch"], indent=2), language="json")
            st.text(f"Patch id: {item['patch_id']}")
            code = _confirmation(
                st,
                ctx,
                ctx.approvals.confirmation_prompt(item["patch_id"]),
                f"confirm-{item['run_id']}",
            )
            approve, deny = st.columns(2)
            if approve.button("Approve", key=f"approve-{item['run_id']}", disabled=not ctx.approvals.enabled):
                try:
                    ctx.approvals.approve(runs[item["run_id"]], code)
                    st.success("Approved and applied.")
                except ApprovalError as exc:
                    st.error(str(exc))
            if deny.button("Deny", key=f"deny-{item['run_id']}"):
                ctx.approvals.deny(runs[item["run_id"]])
                st.info("Denied.")

    st.subheader("Undo")
    undoable = [
        r for r in data["runs"] if r["undo_available"] and ctx.approvals.status.get(r["run_id"]) != "undone"
    ]
    if not undoable:
        st.text("No applied action can be undone.")
    for run in undoable:
        code = _confirmation(
            st,
            ctx,
            ctx.approvals.confirmation_prompt(run["undo_patch_id"] or run["run_id"], "undo"),
            f"undo-confirm-{run['run_id']}",
        )
        if st.button(
            f"Undo {run['run_id']}", key=f"undo-{run['run_id']}", disabled=not ctx.approvals.enabled
        ):
            try:
                ctx.approvals.undo(runs[run["run_id"]], code)
                st.success("Undone.")
            except ApprovalError as exc:
                st.error(str(exc))
    if ctx.approvals.log:
        st.subheader("This session")
        st.text("\n".join(ctx.approvals.log))
