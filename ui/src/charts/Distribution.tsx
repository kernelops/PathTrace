import { max, min, quantile } from "d3-array";
import { scaleLinear, scaleSymlog } from "d3-scale";
import { useState } from "react";
import type { Stats } from "../api/types";
import { formatNumber } from "../lib/format";
import { ChartTooltip, useWidth } from "./common";

export interface DistPoint {
  key: string;
  value: number;
  title: string;
  lines: { label: string; value: string | number }[];
}
export interface DistGroup {
  key: string;
  label: string;
  /** A CSS colour, normally var(--chart-N). */
  color: string;
  points: DistPoint[];
  /** The server's own figures, drawn as the p95 mark and printed under the label. */
  stats?: Stats | null;
}

const MARGIN = { top: 10, right: 28, bottom: 46, left: 168 };
const DOT = 10;
const STEP = DOT + 2;
const MIN_ROW = 66;
const TICK_GAP = 58;
const LOG_TICKS = [0, 1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 1800, 3600, 7200, 14400, 43200, 86400];

/** The first free height for a dot at x: slots go 0, -1, +1, -2, +2 ... steps from the lane's centre. */
function place(placed: { x: number; y: number }[], x: number): number {
  for (let k = 0; k < 40; k += 1) {
    const slot = k === 0 ? 0 : (k % 2 === 1 ? -1 : 1) * Math.ceil(k / 2);
    const y = slot * STEP;
    if (placed.every((other) => Math.hypot(other.x - x, other.y - y) >= STEP)) return y;
  }
  return 0;
}

function tickLabel(value: number): string {
  if (value >= 120 && value % 60 === 0) return `${value / 60} min`;
  return `${formatNumber(value, value < 10 && !Number.isInteger(value) ? 1 : 0)} s`;
}

/**
 * Each group is a lane: every run as a dot placed by its value in seconds, the middle half as a box, the
 * median as a bar, the whiskers from the smallest to the largest value and the 95th percentile as a diamond.
 * The scale is linear or logarithmic (a global run takes minutes and a regional one seconds, so a linear
 * scale would crush the regional dots into one column). Hover for a run, click to open it.
 */
export function Distribution({
  groups,
  ariaLabel,
  onSelect,
  selected,
  unit = "seconds",
}: {
  groups: DistGroup[];
  ariaLabel: string;
  onSelect?: (key: string) => void;
  selected?: string | null;
  unit?: string;
}) {
  const [ref, width] = useWidth(860);
  const all = groups.flatMap((group) => group.points.map((point) => point.value));
  const top = max(all) ?? 0;
  const low = min(all) ?? 0;
  const [override, setOverride] = useState<"linear" | "log" | null>(null);
  const [hover, setHover] = useState<{ title: string; rows: { label: string; value: string | number; color?: string }[]; note?: string; x: number; y: number } | null>(null);
  const wide = top > 0 && top / Math.max(low, 0.5) > 25;
  const kind = override ?? (wide ? "log" : "linear");
  const innerWidth = Math.max(240, width - MARGIN.left - MARGIN.right);
  // The axis ends on a label, so the largest value can always be read from it. A log axis ends on the first of
  // the usual times at or above the largest value; a linear one is rounded up to a tick with `nice`.
  const wantTicks = Math.max(3, Math.floor(innerWidth / 110));
  let domainMax = 1;
  let candidates: number[] = [0, 1];
  if (kind === "log") {
    domainMax = top > 0 ? (LOG_TICKS.find((tick) => tick >= top) ?? top) : 1;
    candidates = LOG_TICKS.filter((tick) => tick <= domainMax);
  } else {
    const nice = scaleLinear().domain([0, top > 0 ? top : 1]).nice(wantTicks);
    domainMax = nice.domain()[1] ?? 1;
    candidates = nice.ticks(wantTicks);
  }
  if (candidates[candidates.length - 1] !== domainMax) candidates.push(domainMax);
  const x = kind === "log" ? scaleSymlog().constant(1).domain([0, domainMax]).range([0, innerWidth]) : scaleLinear().domain([0, domainMax]).range([0, innerWidth]);
  // keep a tick only when there is room for its label after the one before, but never drop the last one
  const ticks: number[] = [];
  for (const tick of candidates) {
    const last = ticks[ticks.length - 1];
    if (last === undefined || x(tick) - x(last) >= TICK_GAP) ticks.push(tick);
  }
  if (ticks[ticks.length - 1] !== domainMax) {
    while (ticks.length > 1 && x(domainMax) - x(ticks[ticks.length - 1] ?? 0) < TICK_GAP) ticks.pop();
    ticks.push(domainMax);
  }
  // Lay out each lane: dots dodge each other, so the lane is as tall as its tallest stack needs.
  const measured = groups.map((group) => {
    const sorted = [...group.points].sort((a, b) => a.value - b.value);
    const placed: { x: number; y: number }[] = [];
    const dots = sorted.map((point) => {
      const px = x(point.value);
      const py = place(placed, px);
      placed.push({ x: px, y: py });
      return { point, px, py };
    });
    const reach = dots.reduce((m, d) => Math.max(m, Math.abs(d.py)), 0);
    return { group, dots, height: Math.max(MIN_ROW, reach * 2 + 44) };
  });
  const lanes = measured.map((lane, index) => ({ ...lane, top: measured.slice(0, index).reduce((sum, other) => sum + other.height, 0) }));
  const plotHeight = measured.reduce((sum, lane) => sum + lane.height, 0);
  const svgHeight = MARGIN.top + plotHeight + MARGIN.bottom;

  const show = (event: { clientX: number; clientY: number }, title: string, rows: { label: string; value: string | number; color?: string }[], note?: string) =>
    setHover({ title, rows, note, x: event.clientX, y: event.clientY });

  const dotTip = (event: { clientX: number; clientY: number }, point: DistPoint, color: string) =>
    show(event, point.title, [{ label: "Time", value: tickLabel(point.value), color }, ...point.lines], onSelect ? "Click to open the run" : undefined);

  return (
    <div className="dist" ref={ref} role="group" aria-label={ariaLabel} data-chart="distribution" data-scale={kind} data-groups={groups.length} data-points={all.length} data-axis-max={domainMax}>
      <div className="dist-tools">
        <span className="dist-unit">Time in {unit}</span>
        <div className="button-row dist-scale" role="group" aria-label="Scale">
          {(["linear", "log"] as const).map((option) => (
            <button key={option} type="button" className="btn btn-small" aria-pressed={kind === option} onClick={() => setOverride(option)} data-scale-button={option}>
              {option === "linear" ? "Linear scale" : "Log scale"}
            </button>
          ))}
        </div>
      </div>
      <div className="dist-scroll">
        <svg width={width} height={svgHeight} role="img" aria-label={ariaLabel} onMouseLeave={() => setHover(null)}>
          <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
            {ticks.map((tick) => (
              <g key={tick} transform={`translate(${x(tick)},0)`} data-tick={tick}>
                <line className="dist-grid" y1={0} y2={plotHeight} />
                <text className="dist-tick" y={plotHeight + 18} textAnchor="middle">
                  {tickLabel(tick)}
                </text>
              </g>
            ))}
            <line className="dist-axis" x1={0} x2={innerWidth} y1={plotHeight} y2={plotHeight} />
            {lanes.map(({ group, dots, top: laneTop, height }, row) => {
              const values = group.points.map((point) => point.value).sort((a, b) => a - b);
              const stats = group.stats ?? null;
              const q1 = quantile(values, 0.25);
              const q3 = quantile(values, 0.75);
              const med = stats?.median ?? quantile(values, 0.5);
              const p95 = stats?.p95;
              const mid = laneTop + height / 2;
              return (
                <g key={group.key} data-lane={group.key} transform={`translate(0,0)`}>
                  <rect className={`dist-lane${row % 2 === 0 ? " dist-lane-alt" : ""}`} x={-MARGIN.left + 4} y={laneTop + 2} width={innerWidth + MARGIN.left + MARGIN.right - 8} height={height - 4} rx={6} />
                  <rect x={-MARGIN.left + 14} y={mid - 31} width={10} height={10} rx={2} fill={group.color} className="dist-swatch" />
                  <text className="dist-label" x={-MARGIN.left + 30} y={mid - 22}>
                    {group.label}
                  </text>
                  <text className="dist-sub" x={-MARGIN.left + 14} y={mid - 4}>
                    {values.length === 0 ? "no values" : `n ${values.length}, median ${tickLabel(Number((med ?? 0).toFixed(2)))}`}
                  </text>
                  {values.length > 0 && (
                    <text className="dist-sub" x={-MARGIN.left + 14} y={mid + 15}>
                      {`p95 ${tickLabel(Number((p95 ?? quantile(values, 0.95) ?? 0).toFixed(2)))}, max ${tickLabel(values[values.length - 1] ?? 0)}`}
                    </text>
                  )}
                  {values.length > 0 && q1 !== undefined && q3 !== undefined && (
                    <g
                      className="dist-summary"
                      data-summary={group.key}
                      onMouseMove={(event) =>
                        show(event, group.label, [
                          { label: "Runs", value: values.length },
                          { label: "Smallest", value: tickLabel(values[0] ?? 0) },
                          { label: "Lower quartile", value: tickLabel(Number(q1.toFixed(2))) },
                          { label: "Median", value: tickLabel(Number((med ?? 0).toFixed(2))) },
                          { label: "Upper quartile", value: tickLabel(Number(q3.toFixed(2))) },
                          { label: "95th percentile", value: tickLabel(Number((p95 ?? quantile(values, 0.95) ?? 0).toFixed(2))) },
                          { label: "Largest", value: tickLabel(values[values.length - 1] ?? 0) },
                          ...(stats?.mean !== undefined ? [{ label: "Mean", value: tickLabel(Number(stats.mean.toFixed(2))) }] : []),
                        ])
                      }
                    >
                      <line className="dist-whisker" x1={x(values[0] ?? 0)} x2={x(values[values.length - 1] ?? 0)} y1={mid} y2={mid} stroke={group.color} />
                      <rect className="dist-box" data-box={group.key} x={x(q1)} y={mid - 14} width={Math.max(1, x(q3) - x(q1))} height={28} rx={3} fill={group.color} stroke={group.color} />
                      {med !== undefined && <line className="dist-median" data-median={group.key} x1={x(med)} x2={x(med)} y1={mid - 18} y2={mid + 18} />}
                      {p95 !== undefined && <path className="dist-p95" data-p95={group.key} d={`M${x(p95)},${mid - 20} l6,6 l-6,6 l-6,-6 z`} fill={group.color} />}
                    </g>
                  )}
                  {dots.map(({ point, px, py }) => (
                    <circle
                      key={point.key}
                      className="dist-dot"
                      data-point={point.key}
                      data-group={group.key}
                      data-value={point.value}
                      data-selected={selected === point.key ? "true" : "false"}
                      cx={px}
                      cy={mid + py}
                      r={DOT / 2}
                      fill={group.color}
                      tabIndex={0}
                      role="button"
                      aria-label={`${point.title}, ${tickLabel(point.value)}`}
                      onMouseEnter={(event) => dotTip(event, point, group.color)}
                      onMouseMove={(event) => dotTip(event, point, group.color)}
                      onMouseLeave={() => setHover(null)}
                      onClick={() => onSelect?.(point.key)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          onSelect?.(point.key);
                        }
                      }}
                    />
                  ))}
                </g>
              );
            })}
          </g>
        </svg>
      </div>
      {hover && (
        <div className="timeline-tip" style={{ left: hover.x + 14, top: hover.y + 16 }}>
          <ChartTooltip title={hover.title} rows={hover.rows} note={hover.note} />
        </div>
      )}
    </div>
  );
}
