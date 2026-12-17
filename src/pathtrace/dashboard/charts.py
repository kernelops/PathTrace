"""Bar charts and colours for the dashboard, drawn with Altair (Vega-Lite), which ships with Streamlit.

The attack-path graphs are in `graphview.py`. Vega draws every label as text in the chart, never as HTML.
"""

from __future__ import annotations

from collections.abc import Mapping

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
