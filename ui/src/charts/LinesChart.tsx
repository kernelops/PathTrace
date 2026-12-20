import { useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Legend } from "../components/controls";
import { AXIS, ChartTooltip, GRID } from "./common";

export interface LineSeries {
  key: string;
  label: string;
  color: string;
  /** Series on the right axis have their own scale (a score out of 100 next to counts). */
  axis?: "left" | "right";
}

export interface LinePoint {
  label: string;
  /** Shown first in the tooltip, for example the scan name. */
  title: string;
  /** Shown under the values in the tooltip. */
  note?: string;
  values: Record<string, number | null>;
}

/** Lines over a list of points with a legend that hides a series and a tooltip that lists every value. */
export function LinesChart({
  points,
  series,
  ariaLabel,
  height = 280,
  leftLabel,
  rightLabel,
}: {
  points: LinePoint[];
  series: LineSeries[];
  ariaLabel: string;
  height?: number;
  leftLabel?: string;
  rightLabel?: string;
}) {
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const toggle = (id: string) =>
    setHidden((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const data = points.map((point) => ({ label: point.label, ...point.values }));
  const hasRight = series.some((item) => item.axis === "right" && !hidden.has(item.key));
  return (
    <div>
      <Legend items={series.map((item) => ({ id: item.key, label: item.label, color: item.color }))} hidden={hidden} onToggle={toggle} />
      <div className="chart" role="group" aria-label={ariaLabel} data-chart="lines" data-points={points.length} style={{ height }}>
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height }}>
          <LineChart data={data} margin={{ top: 16, right: hasRight ? 8 : 16, bottom: 4, left: 4 }} accessibilityLayer>
            <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
            <XAxis dataKey="label" tick={AXIS} stroke={GRID} interval={0} padding={{ left: 24, right: 24 }} />
            <YAxis
              yAxisId="left"
              allowDecimals={false}
              tick={AXIS}
              stroke={GRID}
              width={44}
              label={leftLabel ? { value: leftLabel, angle: -90, position: "insideLeft", style: AXIS, offset: 8 } : undefined}
            />
            {hasRight && (
              <YAxis
                yAxisId="right"
                orientation="right"
                domain={[0, 100]}
                tick={AXIS}
                stroke={GRID}
                width={44}
                label={rightLabel ? { value: rightLabel, angle: 90, position: "insideRight", style: AXIS, offset: 8 } : undefined}
              />
            )}
            <Tooltip
              isAnimationActive={false}
              cursor={{ stroke: "var(--border-strong)" }}
              content={({ active, payload, label }) => {
                if (!active || !payload || payload.length === 0) return null;
                const point = points.find((item) => item.label === label);
                return (
                  <ChartTooltip
                    title={point?.title ?? String(label ?? "")}
                    rows={series.map((item) => ({
                      label: item.label,
                      value: point?.values[item.key] ?? "\u2014",
                      color: item.color,
                    }))}
                    note={point?.note}
                  />
                );
              }}
            />
            {series.map((item) => (
              <Line
                key={item.key}
                yAxisId={item.axis ?? "left"}
                dataKey={item.key}
                name={item.label}
                stroke={item.color}
                strokeWidth={2.5}
                dot={{ r: 4, fill: item.color, stroke: "var(--surface)", strokeWidth: 1.5 }}
                activeDot={{ r: 6 }}
                hide={hidden.has(item.key)}
                isAnimationActive={false}
                connectNulls
              />
            ))}
          </LineChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
