"""Interactive charts for the dashboard, drawn with Altair (Vega-Lite), which ships with Streamlit.

Graphs are built from the plain data in `views.chain` and `views.attack_graph`. You can zoom with the scroll
wheel, pan by dragging, and hover a node or an edge for its details. Clicking a node selects it (the page
reads the selection). Vega draws every label as text in the chart, never as HTML, so a name taken from the
account cannot inject markup.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import altair as alt
import pandas as pd

KIND_COLOURS = {
    "entry": "#f43f5e",
    "identity": "#f59e0b",
    "role": "#a78bfa",
    "network": "#38bdf8",
    "compute": "#22d3ee",
    "data": "#34d399",
    "other": "#94a3b8",
}
KIND_LABELS = {
    "entry": "entry point",
    "identity": "user / escalated identity",
    "role": "IAM role",
    "network": "network / API",
    "compute": "server / function",
    "data": "data",
    "other": "other",
}
EDGE_COLOURS = {"normal": "#64748b", "conditional": "#64748b", "cut": "#ef4444", "removed": "#475569"}
SEVERITY_COLOURS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#38bdf8"}
STATUS_COLOURS = {"pass": "green", "fail": "red", "skipped": "gray"}


def graph(
    data: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    height: int = 420,
    labels: bool = True,
    selectable: bool = False,
) -> alt.LayerChart:
    """A node-link chart. Nodes are coloured by kind; the cheapest cut is red; removed edges are dashed."""
    nodes = pd.DataFrame(data["nodes"])
    edges = pd.DataFrame(data["edges"])
    nodes["kind_label"] = nodes["kind"].map(KIND_LABELS)
    xs = list(nodes["x"]) or [0]
    ys = list(nodes["y"]) or [0]
    x_scale = alt.Scale(domain=[min(xs) - 0.6, max(xs) + 0.6], nice=False)
    y_scale = alt.Scale(domain=[min(ys) - 0.8, max(ys) + 0.8], nice=False)
    x = alt.X("x:Q", axis=None, scale=x_scale)
    y = alt.Y("y:Q", axis=None, scale=y_scale)
    zoom = alt.selection_interval(bind="scales", name="zoom")
    layers: list[alt.Chart] = []

    if not edges.empty:
        edges["dash"] = edges["status"].map(lambda s: "removed" if s == "removed" else "solid")
        edges["mx"] = edges["x"] + (edges["x2"] - edges["x"]) * 0.62
        edges["my"] = edges["y"] + (edges["y2"] - edges["y"]) * 0.62
        edges["tx"] = (edges["x"] + edges["x2"]) / 2
        edges["ty"] = (edges["y"] + edges["y2"]) / 2 + 0.16
        colour = alt.Color(
            "status:N",
            scale=alt.Scale(domain=list(EDGE_COLOURS), range=list(EDGE_COLOURS.values())),
            legend=None,
        )
        tooltip = [
            alt.Tooltip("src:N", title="from"),
            alt.Tooltip("dst:N", title="to"),
            alt.Tooltip("label:N", title="edge"),
            alt.Tooltip("status:N", title="status"),
            alt.Tooltip("paths:Q", title="paths using it"),
        ]
        width = alt.Size("paths:Q", scale=alt.Scale(range=[1.5, 6]), legend=None)
        layers.append(
            alt.Chart(edges)
            .mark_rule(opacity=0.85)
            .encode(
                x=x,
                y=y,
                x2="x2:Q",
                y2="y2:Q",
                color=colour,
                strokeWidth=width,
                strokeDash=alt.StrokeDash(
                    "dash:N",
                    scale=alt.Scale(domain=["solid", "removed"], range=[[1, 0], [6, 4]]),
                    legend=None,
                ),
                tooltip=tooltip,
            )
            .add_params(zoom)
        )
        layers.append(
            alt.Chart(edges)
            .mark_point(shape="triangle-right", filled=True, size=90, opacity=0.9)
            .encode(
                x=alt.X("mx:Q", scale=x_scale), y=alt.Y("my:Q", scale=y_scale), color=colour, tooltip=tooltip
            )
        )
        if labels:
            layers.append(
                alt.Chart(edges)
                .mark_text(fontSize=11, color="#cbd5e1")
                .encode(x=alt.X("tx:Q", scale=x_scale), y=alt.Y("ty:Q", scale=y_scale), text="label:N")
            )

    pick = alt.selection_point(fields=["id"], name="node", on="click")
    node_colour = alt.Color(
        "kind_label:N",
        title="",
        scale=alt.Scale(domain=[KIND_LABELS[k] for k in KIND_COLOURS], range=list(KIND_COLOURS.values())),
        legend=alt.Legend(orient="bottom", direction="horizontal", labelColor="#cbd5e1"),
    )
    node_layer = (
        alt.Chart(nodes)
        .mark_circle(stroke="#0f172a", strokeWidth=2, opacity=1)
        .encode(
            x=x,
            y=y,
            color=node_colour,
            size=alt.Size("paths:Q", scale=alt.Scale(range=[350, 1400]), legend=None),
            tooltip=[
                alt.Tooltip("id:N", title="node"),
                alt.Tooltip("kind_label:N", title="kind"),
                alt.Tooltip("paths:Q", title="attack paths through it"),
            ],
        )
    )
    if selectable:
        node_layer = node_layer.add_params(pick).encode(
            opacity=alt.condition(pick, alt.value(1.0), alt.value(0.35))
        )
    if edges.empty:
        node_layer = node_layer.add_params(zoom)
    layers.append(node_layer)
    layers.append(
        alt.Chart(nodes)
        .mark_text(dy=-24, fontSize=12, fontWeight="bold", color="#e2e8f0")
        .encode(x=x, y=y, text="label:N")
    )
    return (
        alt.layer(*layers)
        .properties(height=height)
        .configure_view(strokeWidth=0)
        .configure(background="transparent")
    )


def severity_bars(counts: Mapping[str, int], title: str = "") -> alt.Chart:
    """Counts by severity, in severity order and colour."""
    frame = pd.DataFrame({"severity": list(counts), "count": list(counts.values())})
    return (
        alt.Chart(frame)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X("severity:N", sort=list(SEVERITY_COLOURS), title=None, axis=alt.Axis(labelAngle=0)),
            y=alt.Y("count:Q", title=None),
            color=alt.Color(
                "severity:N",
                scale=alt.Scale(domain=list(SEVERITY_COLOURS), range=list(SEVERITY_COLOURS.values())),
                legend=None,
            ),
            tooltip=["severity", "count"],
        )
        .properties(height=220, title=title)
        .configure(background="transparent")
    )


def selected_node(event: Any) -> str | None:
    """The node id a click selected in a `graph(..., selectable=True)` chart, if any."""
    try:
        picked = event.selection.get("node") or []
    except AttributeError:
        return None
    return str(picked[0]["id"]) if picked and isinstance(picked[0], Mapping) and "id" in picked[0] else None
