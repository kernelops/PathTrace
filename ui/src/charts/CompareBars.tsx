import { Bar, BarChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Legend } from "../components/controls";
import { AXIS, ChartTooltip, GRID } from "./common";

export interface CompareDatum {
  key: string;
  label: string;
  before: number;
  after: number;
  lines?: { label: string; value: string | number }[];
}

/** Two bars per item (a score before and after), with the band edges drawn as reference lines. */
export function CompareBars({
  data,
  ariaLabel,
  beforeLabel = "Before",
  afterLabel = "After",
  onSelect,
  height = 300,
}: {
  data: CompareDatum[];
  ariaLabel: string;
  beforeLabel?: string;
  afterLabel?: string;
  onSelect?: (key: string) => void;
  height?: number;
}) {
  return (
    <div>
      <Legend
        items={[
          { id: "before", label: beforeLabel, color: "var(--chart-1)" },
          { id: "after", label: afterLabel, color: "var(--chart-2)" },
        ]}
      />
      <div className="chart" role="group" aria-label={ariaLabel} data-chart="compare" data-bars={data.length} style={{ height }}>
        <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height }}>
          <BarChart data={data} margin={{ top: 16, right: 12, bottom: 8, left: 4 }} accessibilityLayer>
            <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
            <XAxis dataKey="label" tick={AXIS} stroke={GRID} interval={0} />
            <YAxis domain={[0, 100]} tick={AXIS} stroke={GRID} width={40} />
            <ReferenceLine y={25} stroke="var(--border-strong)" strokeDasharray="4 4" />
            <ReferenceLine y={50} stroke="var(--border-strong)" strokeDasharray="4 4" />
            <ReferenceLine y={75} stroke="var(--border-strong)" strokeDasharray="4 4" />
            <Tooltip
              isAnimationActive={false}
              cursor={{ fill: "var(--chart-cursor)" }}
              content={({ active, payload }) => {
                const datum = active ? (payload?.[0]?.payload as CompareDatum | undefined) : undefined;
                if (!datum) return null;
                return (
                  <ChartTooltip
                    title={datum.label}
                    rows={[
                      { label: beforeLabel, value: datum.before, color: "var(--chart-1)" },
                      { label: afterLabel, value: datum.after, color: "var(--chart-2)" },
                      { label: "Change", value: `${datum.after - datum.before >= 0 ? "+" : ""}${(datum.after - datum.before).toFixed(1)}` },
                      ...(datum.lines ?? []),
                    ]}
                    note={onSelect ? "Click to open the path" : "Band edges at 25, 50 and 75"}
                  />
                );
              }}
            />
            <Bar
              dataKey="before"
              name={beforeLabel}
              fill="var(--chart-1)"
              isAnimationActive={false}
              radius={[4, 4, 0, 0]}
              maxBarSize={40}
              cursor={onSelect ? "pointer" : undefined}
              onClick={onSelect ? (_bar, index) => data[index] && onSelect(data[index].key) : undefined}
            />
            <Bar
              dataKey="after"
              name={afterLabel}
              fill="var(--chart-2)"
              isAnimationActive={false}
              radius={[4, 4, 0, 0]}
              maxBarSize={40}
              cursor={onSelect ? "pointer" : undefined}
              onClick={onSelect ? (_bar, index) => data[index] && onSelect(data[index].key) : undefined}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
