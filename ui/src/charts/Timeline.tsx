import { extent } from "d3-array";
import { scaleTime } from "d3-scale";
import { useState } from "react";
import { Legend } from "../components/controls";
import { formatShortTime, formatTime } from "../lib/format";
import { ChartTooltip, useWidth } from "./common";

export interface TimelineItem {
  index: number;
  /** The row's name, for example the edge. */
  label: string;
  /** ISO time, or null when no event was recorded. */
  time: string | null;
  group: string;
  color: string;
  /** Drawn as a diamond: the change was made outside the infrastructure code. */
  flagged: boolean;
  lines: { label: string; value: string | number }[];
}

const MARGIN = { top: 12, right: 28, bottom: 36, left: 24 };
const LANE = 54;

/**
 * One lane per item along a time axis. A marker sits where the item's creation event happened, coloured by its
 * group; a diamond is a flagged item; a lane with no time says so. Hover for the details, click to open them.
 */
export function Timeline({
  items,
  groups,
  ariaLabel,
  onSelect,
  selected,
}: {
  items: TimelineItem[];
  groups: { id: string; label: string; color: string; count: number }[];
  ariaLabel: string;
  onSelect?: (index: number) => void;
  selected?: number | null;
}) {
  const [ref, width] = useWidth(860);
  const [hover, setHover] = useState<{ item: TimelineItem; x: number; y: number } | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const innerWidth = Math.max(260, width - MARGIN.left - MARGIN.right);
  const times = items.filter((item) => item.time).map((item) => new Date(item.time as string));
  const [low, high] = extent(times) as [Date | undefined, Date | undefined];
  const start = low ?? new Date(0);
  const end = high ?? new Date(1);
  const span = Math.max(end.getTime() - start.getTime(), 3_600_000);
  const pad = span * 0.06;
  const x = scaleTime()
    .domain([new Date(start.getTime() - pad), new Date(start.getTime() + span + pad)])
    .range([0, innerWidth]);
  const ticks = x.ticks(Math.max(2, Math.floor(innerWidth / 150)));
  const height = MARGIN.top + MARGIN.bottom + Math.max(1, items.length) * LANE;
  const toggle = (id: string) =>
    setHidden((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  return (
    <div className="timeline" ref={ref} data-chart="timeline" data-markers={times.length} data-lanes={items.length} aria-label={ariaLabel} role="group">
      <Legend items={groups.map((group) => ({ id: group.id, label: group.label, color: group.color, count: group.count }))} hidden={hidden} onToggle={toggle} />
      <div className="timeline-scroll">
        <svg width={width} height={height} role="img" aria-label={ariaLabel} onMouseLeave={() => setHover(null)}>
          <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
            {ticks.map((tick) => (
              <g key={tick.getTime()} transform={`translate(${x(tick)},0)`} data-tick={tick.toISOString()}>
                <line className="timeline-grid" y1={0} y2={items.length * LANE} />
                <text className="timeline-tick" y={items.length * LANE + 20} textAnchor="middle">
                  {formatShortTime(tick)}
                </text>
              </g>
            ))}
            {items.map((item, row) => {
              const top = row * LANE;
              const shown = item.time !== null && !hidden.has(item.group);
              const cx = item.time ? x(new Date(item.time)) : 0;
              return (
                <g key={item.index} data-lane={item.index} transform={`translate(0,${top})`}>
                  <rect className={`timeline-lane${row % 2 === 0 ? " timeline-lane-alt" : ""}`} x={-MARGIN.left + 6} width={innerWidth + MARGIN.left + MARGIN.right - 12} height={LANE - 4} rx={6} />
                  <text className="timeline-label" x={-MARGIN.left + 14} y={17}>
                    {item.index + 1}. {item.label}
                  </text>
                  {item.time === null ? (
                    <text className="timeline-none" x={-MARGIN.left + 14} y={38}>
                      No creation event recorded for this edge
                    </text>
                  ) : (
                    shown && (
                      <g
                        className="timeline-marker"
                        data-index={item.index}
                        data-group={item.group}
                        data-flagged={item.flagged ? "true" : "false"}
                        data-selected={selected === item.index ? "true" : "false"}
                        transform={`translate(${cx},34)`}
                        tabIndex={0}
                        role="button"
                        aria-label={`${item.label}, ${formatTime(item.time)}`}
                        onMouseEnter={(event) => setHover({ item, x: event.clientX, y: event.clientY })}
                        onMouseMove={(event) => setHover({ item, x: event.clientX, y: event.clientY })}
                        onMouseLeave={() => setHover(null)}
                        onClick={() => onSelect?.(item.index)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            onSelect?.(item.index);
                          }
                        }}
                      >
                        {item.flagged ? (
                          <path d="M0,-10 L10,0 L0,10 L-10,0 Z" fill={item.color} stroke="var(--surface)" strokeWidth={1.5} />
                        ) : (
                          <circle r={8} fill={item.color} stroke="var(--surface)" strokeWidth={1.5} />
                        )}
                      </g>
                    )
                  )}
                </g>
              );
            })}
            <line className="timeline-axis" x1={0} x2={innerWidth} y1={items.length * LANE} y2={items.length * LANE} />
          </g>
        </svg>
      </div>
      {hover && (
        <div className="timeline-tip" style={{ left: hover.x + 14, top: hover.y + 16 }}>
          <ChartTooltip
            title={hover.item.label}
            rows={[{ label: "Time", value: formatTime(hover.item.time) }, ...hover.item.lines]}
            note={onSelect ? "Click for every field" : undefined}
          />
        </div>
      )}
    </div>
  );
}
