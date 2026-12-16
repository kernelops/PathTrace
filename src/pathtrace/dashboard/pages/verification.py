"""Verification: before and after, patch diff, V0 to V6, agent transcript, bundle download (plan section
14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    st.header("Verification")
    scan = ctx.ws.scan(ctx.scan)
    if not scan.paths:
        st.info("This scan has no attack path to fix.")
        return
    path_id = ctx.path_id or scan.paths[0].path_id
    data = views.verification(ctx.ws, ctx.scan, path_id)
    if data is None:
        st.error("That path is not in this scan.")
        return
    if data["verified"]:
        st.success(f"The baseline's fix for {path_id} passes the verifier.")
    else:
        st.error(f"No baseline fix for {path_id} passes the verifier.")
    st.text(
        f"Replay set: {data['replay_size']} actions, {data['replay_applicable']} allowed today. "
        "A small set makes V3 weak."
    )
    st.subheader("The six checks")
    st.dataframe(data["checks"], hide_index=True)
    if not data["complete"]:
        st.caption(
            "V5 and V6 need AWS (policy validation, the simulator, Access Analyzer) and did not run offline. "
            "A security-group fix has no AWS second opinion on this plan; the live re-attack is its evidence."
        )
    for warning in data["warnings"]:
        st.text(f"note: {warning}")
    if data["patch"]:
        st.subheader("Patch")
        st.json(data["patch"]["ops"])
    if data["tried"]:
        st.subheader("Candidates tried")
        st.dataframe(data["tried"], hide_index=True)
    left, right = st.columns(2)
    with left:
        st.subheader("Before")
        st.graphviz_chart(data["dot_before"])
    with right:
        st.subheader("After (grey dashed: removed)")
        st.graphviz_chart(data["dot_after"])
    if data["diff"]:
        st.subheader("What changed")
        st.json(data["diff"])
    payload = views.bundle_zip(ctx.ws, ctx.scan, path_id)
    if payload is not None:
        st.download_button(
            "Download evidence bundle", payload, file_name=f"{path_id}-evidence.zip", mime="application/zip"
        )
    if data["bundles"]:
        st.subheader("Bundles in this workspace")
        for bundle in data["bundles"]:
            with st.expander(bundle["folder"]):
                if bundle["verdict"]:
                    st.json(bundle["verdict"])
                if bundle["transcript"]:
                    st.text(f"Agent transcript: {len(bundle['transcript'].get('calls', []))} model calls")
                    st.json(bundle["transcript"])
