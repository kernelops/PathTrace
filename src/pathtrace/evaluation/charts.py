"""Charts as plain SVG, with no plotting library (phase S10).

Three kinds are enough for the evaluation: vertical bars (with an optional target line), grouped bars, and
lines on linear or logarithmic axes. Every label is escaped. The output is one self-contained SVG string that
opens in a browser, in the report, or in a Markdown viewer.
"""

import math
from collections.abc import Sequence
from html import escape

W, H = 720, 400
LEFT, RIGHT, TOP, BOTTOM = 70, 20, 50, 80
PALETTE = ("#1f77b4", "#d62728", "#2ca02c", "#9467bd", "#ff7f0e", "#8c564b")


def _e(text: object) -> str:
    return escape(str(text), quote=True)


def _fmt(value: float) -> str:
    if value == 0:
        return "0"
    if 1000 <= abs(value) < 1e7:
        return f"{value:,.0f}"
    if abs(value) >= 1e7 or abs(value) < 0.01:
        return f"{value:.3g}"
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _frame(title: str, ylabel: str, body: list[str], legend: Sequence[str] = ()) -> str:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
        f'role="img" aria-label="{_e(title)}" font-family="sans-serif" font-size="12">',
        f'<rect width="{W}" height="{H}" fill="white"/>',
        f'<text x="{W / 2}" y="24" text-anchor="middle" font-size="15" font-weight="bold">{_e(title)}</text>',
        f'<text x="16" y="{TOP + (H - TOP - BOTTOM) / 2}" text-anchor="middle" '
        f'transform="rotate(-90 16 {TOP + (H - TOP - BOTTOM) / 2})">{_e(ylabel)}</text>',
        *body,
    ]
    for i, name in enumerate(legend):
        x = LEFT + i * 150
        parts.append(
            f'<rect x="{x}" y="{H - 24}" width="12" height="12" fill="{PALETTE[i % len(PALETTE)]}"/>'
        )
        parts.append(f'<text x="{x + 18}" y="{H - 14}">{_e(name)}</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def _axis(top: float, ticks: int = 5) -> tuple[list[str], float]:
    """Gridlines and labels for a 0 to `top` axis. Returns the SVG and the plot height."""
    height = H - TOP - BOTTOM
    out = []
    for i in range(ticks + 1):
        value = top * i / ticks
        y = H - BOTTOM - height * i / ticks
        out.append(f'<line x1="{LEFT}" y1="{y:.1f}" x2="{W - RIGHT}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        out.append(f'<text x="{LEFT - 6}" y="{y + 4:.1f}" text-anchor="end">{_fmt(value)}</text>')
    out.append(f'<line x1="{LEFT}" y1="{TOP}" x2="{LEFT}" y2="{H - BOTTOM}" stroke="#111"/>')
    out.append(f'<line x1="{LEFT}" y1="{H - BOTTOM}" x2="{W - RIGHT}" y2="{H - BOTTOM}" stroke="#111"/>')
    return out, float(height)


def _label(x: float, text: str, limit: int = 14) -> str:
    shown = text if len(text) <= limit else text[: limit - 1] + "…"
    return (
        f'<text x="{x:.1f}" y="{H - BOTTOM + 14}" text-anchor="end" '
        f'transform="rotate(-35 {x:.1f} {H - BOTTOM + 14})">{_e(shown)}</text>'
    )


def bar_chart(
    title: str,
    labels: Sequence[str],
    values: Sequence[float],
    *,
    ylabel: str = "",
    target: float | None = None,
    ymax: float | None = None,
) -> str:
    """One bar per label. `target` draws a dashed line, for a metric's goal."""
    return grouped_bar_chart(
        title, labels, {"": values}, ylabel=ylabel, target=target, ymax=ymax, legend=False
    )


def grouped_bar_chart(
    title: str,
    labels: Sequence[str],
    series: dict[str, Sequence[float]],
    *,
    ylabel: str = "",
    target: float | None = None,
    ymax: float | None = None,
    legend: bool = True,
) -> str:
    top = ymax or max([target or 0.0, *(v for vs in series.values() for v in vs), 1e-9]) * 1.1
    body, height = _axis(top)
    slot = (W - LEFT - RIGHT) / max(1, len(labels))
    width = slot * 0.8 / max(1, len(series))
    for si, values in enumerate(series.values()):
        for i, value in enumerate(values):
            x = LEFT + i * slot + slot * 0.1 + si * width
            bar = height * min(max(value, 0.0), top) / top
            body.append(
                f'<rect x="{x:.1f}" y="{H - BOTTOM - bar:.1f}" width="{width:.1f}" height="{bar:.1f}" '
                f'fill="{PALETTE[si % len(PALETTE)]}"><title>{_e(labels[i])}: {_fmt(value)}</title></rect>'
            )
    for i, text in enumerate(labels):
        body.append(_label(LEFT + i * slot + slot / 2 + 6, text))
    if target is not None:
        y = H - BOTTOM - height * target / top
        body.append(
            f'<line x1="{LEFT}" y1="{y:.1f}" x2="{W - RIGHT}" y2="{y:.1f}" stroke="#d62728" '
            'stroke-dasharray="6 4"/>'
        )
        body.append(
            f'<text x="{W - RIGHT}" y="{y - 4:.1f}" text-anchor="end" fill="#d62728">'
            f"target {_fmt(target)}</text>"
        )
    return _frame(title, ylabel, body, list(series) if legend else ())


def line_chart(
    title: str,
    series: dict[str, Sequence[tuple[float, float]]],
    *,
    xlabel: str = "",
    ylabel: str = "",
    log_x: bool = False,
    log_y: bool = False,
    dashed: Sequence[str] = (),
) -> str:
    """Lines through (x, y) points. Series named in `dashed` are drawn dashed, for extrapolated values."""
    points = [p for s in series.values() for p in s if (p[0] > 0 or not log_x) and (p[1] > 0 or not log_y)]
    if not points:
        raise ValueError("a line chart needs at least one point")
    tx = (lambda v: math.log10(v)) if log_x else (lambda v: v)
    ty = (lambda v: math.log10(v)) if log_y else (lambda v: v)
    xs, ys = [tx(p[0]) for p in points], [ty(p[1]) for p in points]
    x0, x1 = min(xs), max(xs)
    y0, y1 = (min(ys), max(ys)) if log_y else (0.0, max(ys))
    x1, y1 = (x1 if x1 > x0 else x0 + 1), (y1 if y1 > y0 else y0 + 1)
    height, plot_w = H - TOP - BOTTOM, W - LEFT - RIGHT

    def px(v: float) -> float:
        return LEFT + plot_w * (tx(v) - x0) / (x1 - x0)

    def py(v: float) -> float:
        return H - BOTTOM - height * (ty(v) - y0) / (y1 - y0)

    body = []
    for i in range(6):
        t = y0 + (y1 - y0) * i / 5
        y = H - BOTTOM - height * i / 5
        shown = 10**t if log_y else t
        body.append(f'<line x1="{LEFT}" y1="{y:.1f}" x2="{W - RIGHT}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        body.append(f'<text x="{LEFT - 6}" y="{y + 4:.1f}" text-anchor="end">{_fmt(shown)}</text>')
    body.append(f'<line x1="{LEFT}" y1="{TOP}" x2="{LEFT}" y2="{H - BOTTOM}" stroke="#111"/>')
    body.append(f'<line x1="{LEFT}" y1="{H - BOTTOM}" x2="{W - RIGHT}" y2="{H - BOTTOM}" stroke="#111"/>')
    for x in sorted({p[0] for p in points}):
        body.append(f'<text x="{px(x):.1f}" y="{H - BOTTOM + 16}" text-anchor="middle">{_fmt(x)}</text>')
    body.append(
        f'<text x="{LEFT + plot_w / 2}" y="{H - BOTTOM + 36}" text-anchor="middle">{_e(xlabel)}</text>'
    )
    for si, (name, pts) in enumerate(series.items()):
        usable = [p for p in pts if (p[0] > 0 or not log_x) and (p[1] > 0 or not log_y)]
        color = PALETTE[si % len(PALETTE)]
        dash = ' stroke-dasharray="6 4"' if name in dashed else ""
        coords = " ".join(f"{px(x):.1f},{py(y):.1f}" for x, y in usable)
        body.append(f'<polyline points="{coords}" fill="none" stroke="{color}" stroke-width="2"{dash}/>')
        for x, y in usable:
            body.append(
                f'<circle cx="{px(x):.1f}" cy="{py(y):.1f}" r="3.5" fill="{color}">'
                f"<title>{_e(name)}: {_fmt(x)}, {_fmt(y)}</title></circle>"
            )
    return _frame(title, ylabel, body, list(series))
