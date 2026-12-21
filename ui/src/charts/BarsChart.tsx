import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AXIS, ChartTooltip, GRID } from "./common";

export interface BarDatum {
  key: string;
  label: string;
  /** The tooltip's heading when it should say more than the axis label does. */
  title?: string;
  value: number;
  /** A CSS colour, normally a var(--...) token. */
  color: string;
  /** Extra lines for the tooltip. */
  lines?: { label: string; value: string | number }[];
}

interface BarsChartProps {
  data: BarDatum[];
  /** "columns" draws vertical bars; "rows" draws horizontal bars, better for long labels. */
  orientation?: "columns" | "rows";
  height?: number;
  /** What one unit counts, for the tooltip (for example "findings"). */
  unit: string;
  ariaLabel: string;
  selected?: ReadonlySet<string>;
  onSelect?: (key: string) => void;
  /** Rotate the category labels (columns only), for many bars. */
  slantLabels?: boolean;
  /** A fixed range for the value axis, for example [0, 1] for a factor between 0 and 1. */
  domain?: [number, number];
}

function labelWidth(data: BarDatum[]): number {
  const longest = data.reduce((max, item) => Math.max(max, item.label.length), 0);
  return Math.min(240, Math.max(70, longest * 7 + 12));
}

/** A bar chart whose bars, labels and tooltip are all text and CSS variables. */
export function BarsChart({
  data,
  orientation = "columns",
  height,
  unit,
  ariaLabel,
  selected,
  onSelect,
  slantLabels = false,
  domain,
}: BarsChartProps) {
  const decimals = domain !== undefined && domain[1] - domain[0] <= 2;
  const rows = orientation === "rows";
  const chartHeight = height ?? (rows ? Math.max(180, data.length * 30 + 50) : 260);
  const anySelected = (selected?.size ?? 0) > 0;
  return (
    <div className="chart" role="group" aria-label={ariaLabel} data-chart="bars" data-bars={data.length} style={{ height: chartHeight }}>
      <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height: chartHeight }}>
        <BarChart
          data={data}
          layout={rows ? "vertical" : "horizontal"}
          margin={{ top: 18, right: rows ? 34 : 12, bottom: slantLabels ? 40 : 8, left: 4 }}
          accessibilityLayer
        >
          <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={rows} horizontal={!rows} />
          {rows ? (
            <>
              <XAxis type="number" allowDecimals={decimals} domain={domain} tick={AXIS} stroke={GRID} />
              <YAxis type="category" dataKey="label" width={labelWidth(data)} tick={AXIS} stroke={GRID} interval={0} />
            </>
          ) : (
            <>
              <XAxis
                dataKey="label"
                tick={AXIS}
                stroke={GRID}
                interval={0}
                angle={slantLabels ? -30 : 0}
                textAnchor={slantLabels ? "end" : "middle"}
                height={slantLabels ? 56 : 30}
              />
              <YAxis allowDecimals={decimals} domain={domain} tick={AXIS} stroke={GRID} width={decimals ? 48 : 40} />
            </>
          )}
          <Tooltip
            cursor={{ fill: "var(--chart-cursor)" }}
            isAnimationActive={false}
            content={({ active, payload }) => {
              const datum = active ? (payload?.[0]?.payload as BarDatum | undefined) : undefined;
              if (!datum) return null;
              return (
                <ChartTooltip
                  title={datum.title ?? datum.label}
                  rows={[{ label: unit, value: datum.value, color: datum.color }, ...(datum.lines ?? [])]}
                  note={onSelect ? "Click to filter" : undefined}
                />
              );
            }}
          />
          <Bar
            dataKey="value"
            isAnimationActive={false}
            radius={rows ? [0, 4, 4, 0] : [4, 4, 0, 0]}
            onClick={onSelect ? (_bar, index) => data[index] && onSelect(data[index].key) : undefined}
            cursor={onSelect ? "pointer" : undefined}
            maxBarSize={56}
          >
            {data.map((datum) => {
              const on = selected?.has(datum.key) ?? false;
              return (
                <Cell
                  key={datum.key}
                  fill={datum.color}
                  fillOpacity={anySelected && !on ? 0.35 : 1}
                  stroke={on ? "var(--text)" : "none"}
                  strokeWidth={on ? 2 : 0}
                  data-bar={datum.key}
                  data-value={datum.value}
                />
              );
            })}
            <LabelList
              dataKey="value"
              position={rows ? "right" : "top"}
              style={{ fill: "var(--text)", fontSize: 12, fontWeight: 600 }}
            />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
