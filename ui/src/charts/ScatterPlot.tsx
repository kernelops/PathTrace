import { useMemo } from "react";
import { CartesianGrid, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis } from "recharts";
import { Legend } from "../components/controls";
import { AXIS, ChartTooltip, GRID, SEVERITY_COLOR, useWidth } from "./common";

export interface ScatterInput {
  key: string;
  /** The real x value (shown in the tooltip). */
  x: number;
  y: number;
  band: string;
  title: string;
  lines: { label: string; value: string | number }[];
}

export interface ScatterPoint extends ScatterInput {
  /** Where the dot is drawn on x: x plus a sideways offset so no two dots sit on top of each other. */
  drawX: number;
}

/** The plot area, in pixels, that the dots are laid out for. */
export interface PlotArea {
  width: number;
  height: number;
  xMax: number;
  yMax: number;
}

export const DOT_RADIUS = 6;

/**
 * Moves dots sideways, one at a time from the lowest score up, to the nearest free spot (0, +1, -1, +2, ... steps
 * of one dot width) where no earlier dot is closer than a dot's width. The pixel scale is the plot's, so the
 * result holds at the width the chart is drawn at. Only x moves; y is always the score.
 */
export function spread(points: ScatterInput[], plot: PlotArea): ScatterPoint[] {
  const unitX = plot.width / (plot.xMax + 1);
  const unitY = plot.height / plot.yMax;
  const gap = DOT_RADIUS * 2 + 3;
  const placed: ScatterPoint[] = [];
  const ordered = [...points].sort((a, b) => a.y - b.y || a.x - b.x || a.key.localeCompare(b.key));
  for (const point of ordered) {
    let drawX = point.x;
    for (let step = 0; step < 60; step += 1) {
      const side = step % 2 === 1 ? 1 : -1;
      const candidate = point.x + (step === 0 ? 0 : side * Math.ceil(step / 2) * (gap / unitX));
      const free = placed.every(
        (other) => Math.hypot((other.drawX - candidate) * unitX, (other.y - point.y) * unitY) >= gap,
      );
      if (free) {
        drawX = candidate;
        break;
      }
    }
    placed.push({ ...point, drawX });
  }
  // keep the caller's order
  const byKey = new Map(placed.map((point) => [point.key, point]));
  return points.map((point) => byKey.get(point.key) as ScatterPoint);
}

interface DotProps {
  cx?: number;
  cy?: number;
  payload?: ScatterPoint;
}

/** Score against hops: one dot per attack path, coloured by band. A click opens the path. */
export function ScatterPlot({
  inputs,
  ariaLabel,
  xLabel,
  yLabel,
  onSelect,
  height = 320,
}: {
  inputs: ScatterInput[];
  ariaLabel: string;
  xLabel: string;
  yLabel: string;
  onSelect?: (key: string) => void;
  height?: number;
}) {
  const [ref, width] = useWidth(600);
  const maxX = Math.max(1, ...inputs.map((point) => point.x));
  // the plot area inside the chart's margins and axes (about 76 px across, 70 px down)
  const points = useMemo(
    () => spread(inputs, { width: Math.max(120, width - 76), height: Math.max(80, height - 70), xMax: maxX + 1, yMax: 100 }),
    [inputs, width, height, maxX],
  );
  const bands = [...new Set(points.map((point) => point.band))];
  return (
    <div ref={ref} className="chart" role="group" aria-label={ariaLabel} data-chart="scatter" data-points={points.length} style={{ height: height + 34 }}>
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height }}>
          <ScatterChart margin={{ top: 14, right: 18, bottom: 26, left: 8 }}>
            <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
            <XAxis
              type="number"
              dataKey="drawX"
              domain={[0, maxX + 1]}
              allowDecimals={false}
              ticks={Array.from({ length: maxX + 2 }, (_, i) => i)}
              tick={AXIS}
              stroke={GRID}
              label={{ value: xLabel, position: "insideBottom", offset: -14, fill: "var(--chart-axis)", fontSize: 12 }}
            />
            <YAxis
              type="number"
              dataKey="y"
              domain={[0, 100]}
              tick={AXIS}
              stroke={GRID}
              width={48}
              label={{ value: yLabel, angle: -90, position: "insideLeft", offset: 6, fill: "var(--chart-axis)", fontSize: 12 }}
            />
            <Tooltip
              cursor={{ strokeDasharray: "3 3", stroke: "var(--chart-grid)" }}
              isAnimationActive={false}
              content={({ active, payload }) => {
                const point = active ? (payload?.[0]?.payload as ScatterPoint | undefined) : undefined;
                if (!point) return null;
                return (
                  <ChartTooltip
                    title={point.title}
                    rows={[
                      { label: xLabel, value: point.x },
                      { label: yLabel, value: point.y, color: SEVERITY_COLOR[point.band] },
                      ...point.lines,
                    ]}
                    note={onSelect ? "Click to open the path" : undefined}
                  />
                );
              }}
            />
            <Scatter
              data={points}
              isAnimationActive={false}
              shape={(props: DotProps) => {
                const point = props.payload;
                if (!point || props.cx === undefined || props.cy === undefined) return <g />;
                return (
                  <circle
                    cx={props.cx}
                    cy={props.cy}
                    r={DOT_RADIUS}
                    fill={SEVERITY_COLOR[point.band] ?? "var(--chart-1)"}
                    stroke="var(--surface)"
                    strokeWidth={1.5}
                    data-point={point.key}
                    data-band={point.band}
                    data-x={point.x}
                    data-y={point.y}
                    cursor={onSelect ? "pointer" : undefined}
                    onClick={onSelect ? () => onSelect(point.key) : undefined}
                  />
                );
              }}
            />
          </ScatterChart>
        </ResponsiveContainer>
      </div>
      <Legend items={bands.map((band) => ({ id: band, label: band, color: SEVERITY_COLOR[band] ?? "var(--chart-1)" }))} />
    </div>
  );
}
