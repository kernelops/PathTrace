import { useEffect, useRef, useState, type RefObject } from "react";

export interface TipRow {
  label: string;
  value: string | number;
  color?: string;
}

/** The box a chart shows on hover. Text only; colours come from CSS variables. */
export function ChartTooltip({ title, rows, note }: { title?: string; rows: TipRow[]; note?: string }) {
  return (
    <div className="chart-tooltip" data-chart-tooltip="true">
      {title && <div className="chart-tooltip-title">{title}</div>}
      {rows.map((row) => (
        <div className="chart-tooltip-row" key={row.label}>
          {row.color && <span className="swatch" style={{ background: row.color }} aria-hidden="true" />}
          <span className="chart-tooltip-label">{row.label}</span>
          <span className="chart-tooltip-value">{row.value}</span>
        </div>
      ))}
      {note && <div className="chart-tooltip-note">{note}</div>}
    </div>
  );
}

/** Colours the charts take from tokens.css. These are CSS values, not hex, so a theme switch recolours them. */
export const AXIS = { fill: "var(--chart-axis)", fontSize: 12 } as const;
export const GRID = "var(--chart-grid)";
export const SERIES = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `var(--chart-${n})`);
export const seriesColor = (index: number): string => SERIES[index % SERIES.length] ?? "var(--chart-1)";

export const SEVERITY_COLOR: Record<string, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

/** The width of an element, kept up to date. `fallback` is used before the first measurement and in tests. */
export function useWidth(fallback = 720): [RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    const measure = () => {
      const next = Math.floor(node.getBoundingClientRect().width);
      if (next > 0) setWidth(next);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}
