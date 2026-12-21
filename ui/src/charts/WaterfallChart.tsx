import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AXIS, ChartTooltip, GRID } from "./common";

export interface WaterfallStep {
  key: string;
  /** Short axis label. */
  label: string;
  title: string;
  /** What is printed on the bar: the value for the first and last bar, the change for the others. */
  text: string;
  /** Where the floating bar starts and ends, in score points. */
  from: number;
  to: number;
  color: string;
  lines: { label: string; value: string | number }[];
}

interface Datum extends WaterfallStep {
  range: [number, number];
  change: number;
}

/**
 * How a score is reached, one factor at a time: the first bar is the exposure, each next bar floats from the
 * running value before the factor to the running value after it, and the last bar is the score.
 */
export function WaterfallChart({
  steps,
  ariaLabel,
  height = 300,
}: {
  steps: WaterfallStep[];
  ariaLabel: string;
  height?: number;
}) {
  const data: Datum[] = steps.map((step) => ({
    ...step,
    range: [Math.min(step.from, step.to), Math.max(step.from, step.to)],
    change: step.to - step.from,
  }));
  return (
    <div className="chart" role="group" aria-label={ariaLabel} data-chart="waterfall" data-bars={data.length} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height }}>
        <BarChart data={data} margin={{ top: 22, right: 12, bottom: 8, left: 4 }}>
          <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="label" tick={AXIS} stroke={GRID} interval={0} height={30} />
          <YAxis domain={[0, 100]} tick={AXIS} stroke={GRID} width={40} />
          <Tooltip
            cursor={{ fill: "var(--chart-cursor)" }}
            isAnimationActive={false}
            content={({ active, payload }) => {
              const datum = active ? (payload?.[0]?.payload as Datum | undefined) : undefined;
              if (!datum) return null;
              return (
                <ChartTooltip
                  title={datum.title}
                  rows={[
                    { label: "Running score", value: datum.to.toFixed(2), color: datum.color },
                    { label: "Change", value: `${datum.change >= 0 ? "+" : ""}${datum.change.toFixed(2)}` },
                    ...datum.lines,
                  ]}
                />
              );
            }}
          />
          <Bar dataKey="range" isAnimationActive={false} radius={[3, 3, 3, 3]} maxBarSize={64} minPointSize={3}>
            {data.map((datum) => (
              <Cell key={datum.key} fill={datum.color} data-bar={datum.key} data-from={datum.from} data-to={datum.to} />
            ))}
            <LabelList dataKey="text" position="top" style={{ fill: "var(--text)", fontSize: 12, fontWeight: 600 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
