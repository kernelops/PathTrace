"""Attack paths: ranked list, score breakdown, best cut, a picture, and "propose a fix" (plan section 14)."""

from typing import Any

from pathtrace.dashboard import views


def render(st: Any, ctx: Any) -> None:
    data = views.attack_paths(ctx.ws, ctx.scan)
    st.header("Attack paths")
    if not data["rows"]:
        st.success("No attack path was found in this scan.")
        return
    st.dataframe(data["rows"], hide_index=True)
    detail = views.path_detail(ctx.ws, ctx.scan, ctx.path_id or data["rows"][0]["path_id"])
    if detail is None:
        st.error("That path is not in this scan.")
        return
    st.subheader(f"{detail['path_id']}: {detail['route']}")
    a, b = st.columns(2)
    a.metric("Risk score", detail["score"])
    b.metric("Band", detail["band"])
    st.dataframe(detail["breakdown"], hide_index=True)
    st.text(detail["formula"])
    st.graphviz_chart(detail["dot"])
    st.dataframe(detail["edges"], hide_index=True)
    st.text(
        "Cheapest fix (red above): "
        + ("; ".join(detail["cheapest_cut"]) or "no edge on this path can be removed")
    )
    if st.button("Propose a fix", key=f"propose-{detail['path_id']}"):
        ctx.state["fix_for"] = (ctx.scan, detail["path_id"])
    if ctx.state.get("fix_for") == (ctx.scan, detail["path_id"]):
        fix = views.propose_fix(ctx.ws, ctx.scan, detail["path_id"])
        if fix and fix["verified"]:
            st.success(
                "The baseline found a fix that passes the verifier. Details are on the Verification page."
            )
            st.json(fix["patch"]["ops"])
        elif fix:
            st.warning("The baseline found no fix that passes the verifier.")
            st.dataframe(fix["tried"], hide_index=True)
