"""Verification: the V0 to V6 checks on a path's fix, the patch, before and after, and the evidence bundle
(plan section 14). Fixes saved by `pathtrace precompute` open instantly; others are worked out on first
view."""

from typing import Any

from pathtrace.dashboard import charts, views

STATUS_ICONS = {
    "pass": ":material/check_circle:",
    "fail": ":material/cancel:",
    "skipped": ":material/remove:",
}
STATUS_MARKS = {"pass": "✅ pass", "fail": "❌ fail", "skipped": "⏭ skipped"}


def render(st: Any, ctx: Any) -> None:
    st.header(":material/verified: Verification")
    scan = ctx.ws.scan(ctx.scan)
    if not scan.paths:
        st.info("This scan has no attack path to fix.")
        return
    path_id = ctx.path_id or scan.paths[0].path_id
    saved = ctx.ws.precomputed(ctx.scan, path_id) is not None
    with st.spinner("Working out and verifying a fix for this path (about a minute on a real account) ..."):
        data = views.verification(ctx.ws, ctx.scan, path_id)
    if data is None:
        st.error("That path is not in this scan.")
        return
    if data["verified"]:
        st.success(f"The baseline's fix for {path_id} passes the verifier.", icon=":material/verified_user:")
    else:
        st.error(f"No baseline fix for {path_id} passes the verifier.", icon=":material/gpp_bad:")

    checks = data["checks"]
    badges = st.columns(max(1, len(checks)))
    for column, check in zip(badges, checks, strict=False):
        column.badge(
            f"{check['id']} {check['status']}",
            icon=STATUS_ICONS.get(check["status"]),
            color=charts.STATUS_COLOURS.get(check["status"], "gray"),
        )
    a, b, c = st.columns(3)
    a.metric("Checks passed", f"{sum(x['status'] == 'pass' for x in checks)} / {len(checks)}", border=True)
    b.metric(
        "Normal actions still allowed", f"{data['replay_applicable']} / {data['replay_size']}", border=True
    )
    c.metric("Candidate fixes tried", len(data["tried"]), border=True)

    st.subheader("The checks")
    st.dataframe(
        [{**x, "status": STATUS_MARKS.get(x["status"], x["status"])} for x in checks],
        hide_index=True,
        column_config={"reason": st.column_config.TextColumn("reason", width="large")},
    )
    if not data["complete"]:
        st.caption(
            "V5 and V6 need AWS (policy validation, the simulator, Access Analyzer) and did not run offline. "
            "A security-group fix has no AWS second opinion on this plan; the live re-attack is its evidence."
        )
    st.caption(
        f"Replay set: {data['replay_size']} normal actions, {data['replay_applicable']} allowed today. "
        "A small set makes V3 weak." + ("  ·  Loaded from the saved fixes." if saved else "")
    )
    for warning in data["warnings"]:
        st.text(f"note: {warning}")

    picture, patch, changed, tried, evidence = st.tabs(
        [
            ":material/compare_arrows: Before and after",
            ":material/code: The patch",
            ":material/difference: What changed",
            ":material/list: Candidates tried",
            ":material/folder_zip: Evidence",
        ]
    )
    with picture:
        left, right = st.columns(2)
        with left:
            st.subheader("Before")
            st.caption("Red: the edge the fix removes.")
            st.altair_chart(charts.graph(views.chain(ctx.ws, ctx.scan, path_id), height=300), width="stretch")
        with right:
            st.subheader("After")
            st.caption("Dashed grey: removed. The path no longer reaches its target.")
            after = views.chain(ctx.ws, ctx.scan, path_id, removed=data.get("removed", []))
            st.altair_chart(charts.graph(after, height=300), width="stretch")
        if data["removed_edges"]:
            st.text("Removed: " + "; ".join(data["removed_edges"]))
    with patch:
        if data["patch"]:
            st.json(data["patch"]["ops"])
        else:
            st.text("No patch passed, so there is nothing to apply.")
    with changed:
        if data["diff"]:
            st.json(data["diff"])
        else:
            st.text("Nothing changed.")
    with tried:
        st.dataframe(data["tried"], hide_index=True)
    with evidence:
        payload = views.bundle_zip(ctx.ws, ctx.scan, path_id)
        if payload is not None:
            st.download_button(
                "Download evidence bundle",
                payload,
                file_name=f"{path_id}-evidence.zip",
                mime="application/zip",
                icon=":material/download:",
            )
        for bundle in data["bundles"]:
            with st.expander(bundle["folder"]):
                if bundle["verdict"]:
                    st.json(bundle["verdict"])
                if bundle["transcript"]:
                    st.text(f"Agent transcript: {len(bundle['transcript'].get('calls', []))} model calls")
                    st.json(bundle["transcript"])
