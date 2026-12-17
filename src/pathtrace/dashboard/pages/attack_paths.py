"""Attack paths: every path as one interactive graph, the ranked list, and one path in detail with its score,
its chain and the cheapest fix (plan section 14)."""

from typing import Any

from pathtrace.dashboard import charts, views

BAND_COLOURS = {"critical": "red", "high": "orange", "medium": "yellow", "low": "blue"}
LEAKED = ("user:", "role:", "admin:")


def _ranked(st: Any, ctx: Any, rows: list[dict[str, Any]], key: str) -> None:
    """The ranked list. Clicking a row opens that path."""
    event = st.dataframe(
        rows,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key=key,
        column_order=["rank", "route", "score", "band", "hops", "conditional", "cheapest_fix", "path_id"],
        column_config={
            "score": st.column_config.ProgressColumn("risk", min_value=0, max_value=100, format="%.1f"),
            "route": st.column_config.TextColumn("route", width="medium"),
            "cheapest_fix": st.column_config.TextColumn("cheapest fix", width="large"),
            "conditional": st.column_config.CheckboxColumn("conditional"),
        },
    )
    picked = getattr(getattr(event, "selection", None), "rows", None) or []
    if picked and ctx.go_to and rows[picked[0]]["path_id"] != ctx.path_id:
        ctx.go_to(path_id=rows[picked[0]]["path_id"])


def render(st: Any, ctx: Any) -> None:
    data = views.attack_paths(ctx.ws, ctx.scan)
    st.header(":material/route: Attack paths")
    rows = data["rows"]
    if not rows:
        st.success("No attack path was found in this scan.")
        return
    a, b, c, d = st.columns(4)
    a.metric("Attack paths", len(rows), border=True)
    b.metric("Critical or high", sum(r["band"] in ("critical", "high") for r in rows), border=True)
    c.metric("From the internet", sum(r["entry"] == "internet" for r in rows), border=True)
    d.metric("From a leaked identity", sum(r["entry"].startswith(LEAKED) for r in rows), border=True)

    whole, ranked = st.tabs(
        [":material/hub: All paths as one graph", ":material/format_list_numbered: Ranked list"]
    )
    with whole:
        st.caption(
            "Every attack path merged, left to right from the entry point. Bigger nodes and thicker "
            "edges are on more paths; red edges are the cheapest fixes. Scroll to zoom, drag to pan, "
            "hover for details, click a node to list the paths through it."
        )
        merged = views.attack_graph(ctx.ws, ctx.scan)
        event = st.altair_chart(
            charts.graph(merged, height=560, labels=False, selectable=True),
            on_select="rerun",
            selection_mode=["node"],
            key=f"graph-{ctx.scan}",
            width="stretch",
        )
        node = charts.selected_node(event)
        if node:
            through = [r for r in rows if r["path_id"] in set(merged["paths_through"].get(node, []))]
            st.subheader(f"{len(through)} path(s) through {views.short_name(node)}")
            _ranked(st, ctx, through, key=f"through-{ctx.scan}-{node}-{ctx.path_id}")
    with ranked:
        st.caption("Click a row to open that path below.")
        _ranked(st, ctx, rows, key=f"rank-{ctx.scan}-{ctx.path_id}")

    detail = views.path_detail(ctx.ws, ctx.scan, ctx.path_id or rows[0]["path_id"])
    if detail is None:
        st.error("That path is not in this scan.")
        return
    path_id = detail["path_id"]
    with st.container(border=True):
        top, badge = st.columns([5, 1])
        top.subheader(next(r["route"] for r in rows if r["path_id"] == path_id))
        top.caption(path_id)
        badge.badge(detail["band"].upper(), color=BAND_COLOURS.get(detail["band"], "gray"))
        a, b, c, d = st.columns(4)
        a.metric("Risk score", detail["score"], border=True)
        b.metric("Band", detail["band"], border=True)
        c.metric("Hops", len(detail["edges"]), border=True)
        d.metric("Entry", views.short_name(detail["route"].split(" -> ")[0]), border=True)

        chain_tab, score_tab, fix_tab = st.tabs(
            [
                ":material/timeline: The chain",
                ":material/calculate: Why this score",
                ":material/build: The fix",
            ]
        )
        with chain_tab:
            st.caption("The red edge is the cheapest fix. Hover an edge for its details.")
            st.altair_chart(charts.graph(views.chain(ctx.ws, ctx.scan, path_id), height=300), width="stretch")
            st.dataframe(detail["edges"], hide_index=True)
        with score_tab:
            st.dataframe(detail["breakdown"], hide_index=True)
            st.code(detail["formula"], language="text")
        with fix_tab:
            st.text(
                "Cheapest fix (red in the chain): "
                + ("; ".join(detail["cheapest_cut"]) or "no edge on this path can be removed")
            )
            if st.button(
                "Propose a fix", key=f"propose-{path_id}", type="primary", icon=":material/auto_fix_high:"
            ):
                ctx.state["fix_for"] = (ctx.scan, path_id)
            if ctx.state.get("fix_for") == (ctx.scan, path_id):
                fix = views.propose_fix(ctx.ws, ctx.scan, path_id)
                if fix and fix["verified"]:
                    st.success(
                        "The baseline found a fix that passes the verifier. "
                        "Details are on the Verification page."
                    )
                    st.json(fix["patch"]["ops"])
                    if ctx.go_to and st.button("Open Verification", icon=":material/verified:"):
                        ctx.go_to(page="Verification", path_id=path_id)
                elif fix:
                    st.warning("The baseline found no fix that passes the verifier.")
                    st.dataframe(fix["tried"], hide_index=True)
