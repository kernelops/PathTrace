import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { MitreTactic } from "../api/types";
import { AXIS, ChartTooltip, GRID } from "../charts/common";

interface Datum {
  key: string;
  label: string;
  covered: number;
  gap: number;
  /** What the bars draw: null for a count of zero, so no empty bar is drawn. */
  coveredBar: number | null;
  gapBar: number | null;
  total: number;
  percent: number;
}

/** For each tactic: the techniques with evidence next to the ones without. A bar is as long as its count. */
export function CoverageChart({ tactics, onSelect, selected }: { tactics: MitreTactic[]; onSelect?: (shortname: string) => void; selected?: string }) {
  const data: Datum[] = tactics
    .filter((t) => !t.empty)
    .map((t) => ({ key: t.shortname, label: t.name, covered: t.covered, gap: t.iaas - t.covered, coveredBar: t.covered || null, gapBar: t.iaas - t.covered || null, total: t.iaas, percent: t.percent }));
  const height = Math.max(220, data.length * 34 + 60);
  return (
    <div className="chart" role="group" aria-label="Covered and uncovered techniques per tactic" data-chart="coverage" data-bars={data.length * 2} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%" initialDimension={{ width: 600, height }}>
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 40, bottom: 8, left: 4 }} accessibilityLayer>
          <CartesianGrid stroke={GRID} strokeDasharray="3 3" horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={AXIS} stroke={GRID} />
          <YAxis type="category" dataKey="label" width={150} tick={AXIS} stroke={GRID} interval={0} />
          <Tooltip
            cursor={{ fill: "var(--chart-cursor)" }}
            isAnimationActive={false}
            content={({ active, payload }) => {
              const datum = active ? (payload?.[0]?.payload as Datum | undefined) : undefined;
              if (!datum) return null;
              return (
                <ChartTooltip
                  title={datum.label}
                  rows={[
                    { label: "With evidence", value: datum.covered, color: "var(--chart-3)" },
                    { label: "No evidence (gap)", value: datum.gap, color: "var(--cover-gap)" },
                    { label: "IaaS techniques", value: datum.total },
                    { label: "Covered", value: `${datum.percent}%` },
                  ]}
                  note={onSelect ? "Click to open this tactic in the matrix" : undefined}
                />
              );
            }}
          />
          <Bar dataKey="coveredBar" stackId="a" isAnimationActive={false} cursor={onSelect ? "pointer" : undefined} onClick={onSelect ? (_bar, index) => data[index] && onSelect(data[index].key) : undefined}>
            {data.map((datum) => (
              <Cell key={datum.key} fill="var(--chart-3)" stroke={selected === datum.key ? "var(--text)" : "none"} strokeWidth={selected === datum.key ? 2 : 0} data-bar={`covered-${datum.key}`} data-value={datum.covered} />
            ))}
          </Bar>
          <Bar dataKey="gapBar" stackId="a" isAnimationActive={false} cursor={onSelect ? "pointer" : undefined} onClick={onSelect ? (_bar, index) => data[index] && onSelect(data[index].key) : undefined}>
            {data.map((datum) => (
              <Cell key={datum.key} fill="var(--cover-gap)" stroke={selected === datum.key ? "var(--text)" : "none"} strokeWidth={selected === datum.key ? 2 : 0} data-bar={`gap-${datum.key}`} data-value={datum.gap} />
            ))}
            <LabelList dataKey="percent" position="right" formatter={(value: unknown) => `${String(value)}%`} style={{ fill: "var(--text)", fontSize: 12, fontWeight: 600 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
