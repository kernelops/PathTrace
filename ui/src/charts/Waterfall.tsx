import { scaleLinear } from "d3-scale";
import { useState } from "react";
import { formatDuration, formatTime } from "../lib/format";
import { ChartTooltip, useWidth } from "./common";

export interface WaterfallInterval {
  name: string;
  /** The two moments the interval lies between, for example "t0" and "t1". */
  from?: string;
  to?: string;
  text: string;
  /** Seconds from t0 to the start of this interval; null when the start was not recorded. */
  offset_s: number | null;
  /** Length of the interval in seconds; null when its end was not recorded. */
  seconds: number | null;
  start?: string | null;
  end?: string | null;
}

const LABEL = 208;
const RIGHT = 96;
const ROW = 44;
const TOP = 8;
const BOTTOM = 42;
const FLOOR_PX = 1.5;
const COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)"];

/**
 * A run's four intervals laid end to end on one time axis (t0 at the left): each bar starts where the
 * interval before it ended and is as long as the interval took, so a bar's width is its share of MTTR.
 * An interval whose end was never recorded says "not reached".
 */
export function Waterfall({
  intervals,
  ariaLabel,
  caption,
}: {
  intervals: WaterfallInterval[];
  ariaLabel: string;
  /** Printed above the chart, for example "median of 3 runs". */
  caption?: string;
}) {
  const [ref, width] = useWidth(720);
  const [hover, setHover] = useState<{ item: WaterfallInterval; x: number; y: number } | null>(null);
  const innerWidth = Math.max(160, width - LABEL - RIGHT);
  const total = Math.max(
    0.001,
    ...intervals.map((item) => (item.offset_s ?? 0) + (item.seconds ?? 0)),
  );
  const x = scaleLinear().domain([0, total]).range([0, innerWidth]);
  const ticks = x.ticks(Math.max(2, Math.floor(innerWidth / 120)));
  const height = TOP + intervals.length * ROW + BOTTOM;
  const reached = intervals.filter((item) => item.seconds !== null).length;
  return (
    <div className="runwf" ref={ref} role="group" aria-label={ariaLabel} data-chart="runwaterfall" data-intervals={intervals.length} data-reached={reached} data-total={total}>
      {caption && <p className="card-sub">{caption}</p>}
      <svg width={width} height={height} role="img" aria-label={ariaLabel} onMouseLeave={() => setHover(null)}>
        <g transform={`translate(${LABEL},${TOP})`}>
          {ticks.map((tick) => (
            <g key={tick} transform={`translate(${x(tick)},0)`}>
              <line className="runwf-grid" y1={0} y2={intervals.length * ROW} />
              <text className="runwf-tick" y={intervals.length * ROW + 18} textAnchor="middle">
                {formatDuration(tick)}
              </text>
            </g>
          ))}
          <line className="runwf-axis" x1={0} x2={innerWidth} y1={intervals.length * ROW} y2={intervals.length * ROW} />
          {intervals.map((item, row) => {
            const top = row * ROW;
            const start = item.offset_s ?? 0;
            const drawn = item.seconds !== null && item.offset_s !== null;
            const exact = drawn ? x(item.seconds as number) - x(0) : 0;
            const barWidth = drawn ? Math.max(FLOOR_PX, exact) : 0;
            const floored = drawn && exact < FLOOR_PX;
            const left = x(start);
            const valueText = drawn ? formatDuration(item.seconds) : "not reached";
            return (
              <g key={item.name} data-interval={item.name} transform={`translate(0,${top})`}>
                <rect className={`runwf-lane${row % 2 === 0 ? " runwf-lane-alt" : ""}`} x={-LABEL + 4} y={2} width={width - 8} height={ROW - 4} rx={5} />
                <text className="runwf-label" x={-LABEL + 12} y={18}>
                  {item.name}
                </text>
                <text className="runwf-sub" x={-LABEL + 12} y={36}>
                  {item.from && item.to ? `${item.from} to ${item.to}` : "interval"}
                </text>
                {drawn ? (
                  <rect
                    className="runwf-bar"
                    data-bar={item.name}
                    data-seconds={item.seconds as number}
                    data-offset={start}
                    data-floored={floored ? "true" : "false"}
                    x={left}
                    y={11}
                    width={barWidth}
                    height={ROW - 22}
                    rx={3}
                    fill={COLORS[row % COLORS.length]}
                    tabIndex={0}
                    role="img"
                    aria-label={`${item.name}: ${valueText}`}
                    onMouseEnter={(event) => setHover({ item, x: event.clientX, y: event.clientY })}
                    onMouseMove={(event) => setHover({ item, x: event.clientX, y: event.clientY })}
                    onMouseLeave={() => setHover(null)}
                  />
                ) : null}
                <text className={drawn ? "runwf-value" : "runwf-none"} data-value={item.name} x={drawn ? left + barWidth + 8 : Math.min(left, innerWidth - 80) + 6} y={ROW / 2 + 4}>
                  {valueText}
                </text>
              </g>
            );
          })}
        </g>
      </svg>
      {hover && (
        <div className="timeline-tip" style={{ left: hover.x + 14, top: hover.y + 16 }}>
          <ChartTooltip
            title={hover.item.name}
            rows={[
              { label: "Length", value: formatDuration(hover.item.seconds) },
              { label: "Starts after t0", value: formatDuration(hover.item.offset_s) },
              ...(hover.item.start ? [{ label: "From", value: formatTime(hover.item.start) }] : []),
              ...(hover.item.end ? [{ label: "To", value: formatTime(hover.item.end) }] : []),
            ]}
            note={hover.item.text}
          />
        </div>
      )}
    </div>
  );
}
