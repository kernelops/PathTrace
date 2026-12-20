import { extent } from "d3-array";
import { scaleTime } from "d3-scale";
import { useMemo, useState } from "react";
import type { AttackSession, SessionStep } from "../api/types";
import { Legend } from "../components/controls";
import { formatShortTime, formatTime } from "../lib/format";
import { ChartTooltip, seriesColor, useWidth } from "./common";

interface Point {
  session: AttackSession;
  sessionIndex: number;
  step: SessionStep;
  stepIndex: number;
  lane: string;
  x: number;
  y: number;
  row: number;
}

const MARGIN = { top: 18, right: 24, bottom: 38, left: 168 };
const LANE_HEIGHT = 36;
/** Steps closer than this on one lane are stacked into rows, so no two markers sit on top of each other. */
const MARKER_GAP = 24;
const ROW_HEIGHT = 24;
const MAX_ROWS = 8;

function laneName(lanes: { shortname: string; name: string }[], shortname: string): string {
  return lanes.find((lane) => lane.shortname === shortname)?.name ?? (shortname === "unknown" ? "Not mapped" : shortname);
}

/**
 * Attack sessions on a time axis, one lane per ATT&CK tactic. A dot is a step, a ring means a detection
 * rule fired on it, a cross means the call was refused. Dots of one session are joined in time order.
 */
export function SwimLane({
  sessions,
  lanes,
  selected,
  onSelect,
}: {
  sessions: AttackSession[];
  lanes: { shortname: string; name: string }[];
  selected: { session: string; step: number } | null;
  onSelect: (pick: { session: string; step: number } | null) => void;
}) {
  const [ref, width] = useWidth(860);
  const [showAll, setShowAll] = useState(false);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [hover, setHover] = useState<Point | null>(null);

  const used = useMemo(() => {
    const seen = new Set<string>();
    for (const session of sessions) for (const step of session.steps) seen.add(step.tactic || "unknown");
    return seen;
  }, [sessions]);

  const laneKeys = useMemo(() => {
    const order = lanes.map((lane) => lane.shortname);
    const wanted = order.filter((key) => showAll || used.has(key));
    const extra = [...used].filter((key) => !order.includes(key));
    return [...wanted, ...extra];
  }, [lanes, used, showAll]);

  const innerWidth = Math.max(240, width - MARGIN.left - MARGIN.right);

  const times = sessions.flatMap((session) => session.steps.map((step) => new Date(step.time)));
  const [low, high] = extent(times) as [Date | undefined, Date | undefined];
  const start = low ?? new Date(0);
  const end = high ?? new Date(1);
  const span = Math.max(end.getTime() - start.getTime(), 60_000);
  const pad = span * 0.04;
  const x = scaleTime()
    .domain([new Date(start.getTime() - pad), new Date(start.getTime() + span + pad)])
    .range([0, innerWidth]);

  // Place every shown step in time order; on a lane, a step too close to the last one in a row goes in the
  // next row. A lane grows to hold its rows.
  const shown = sessions.flatMap((session, sessionIndex) =>
    hidden.has(session.id)
      ? []
      : session.steps.map((step, stepIndex) => ({
          session,
          sessionIndex,
          step,
          stepIndex,
          lane: step.tactic || "unknown",
          x: x(new Date(step.time)),
        })),
  );
  const lastX = new Map<string, number[]>();
  const placed = [...shown]
    .sort((a, b) => a.x - b.x)
    .map((item) => {
      const rowsOfLane = lastX.get(item.lane) ?? [];
      let row = rowsOfLane.findIndex((last) => item.x - last >= MARKER_GAP);
      if (row === -1) row = Math.min(rowsOfLane.length, MAX_ROWS - 1);
      rowsOfLane[row] = item.x;
      lastX.set(item.lane, rowsOfLane);
      return { ...item, row };
    });
  const laneRows = (key: string) => Math.max(1, lastX.get(key)?.length ?? 1);
  const laneHeight = (key: string) => Math.max(LANE_HEIGHT, laneRows(key) * ROW_HEIGHT + 12);
  const laneTop = new Map<string, number>();
  let total = 0;
  for (const key of laneKeys) {
    laneTop.set(key, total);
    total += laneHeight(key);
  }
  const height = MARGIN.top + MARGIN.bottom + Math.max(total, LANE_HEIGHT);

  const points: Point[] = placed.map((item) => {
    const top = laneTop.get(item.lane) ?? 0;
    const used = laneRows(item.lane) * ROW_HEIGHT;
    return { ...item, y: top + (laneHeight(item.lane) - used) / 2 + ROW_HEIGHT / 2 + item.row * ROW_HEIGHT };
  });

  const ticks = x.ticks(Math.max(2, Math.floor(innerWidth / 130)));
  const toggle = (id: string) =>
    setHidden((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <div className="swimlane" ref={ref} data-chart="swimlane" data-steps={points.length}>
      <div className="swimlane-tools">
        <Legend
          items={sessions.map((session, index) => ({
            id: session.id,
            label: `${session.id} (${session.steps.length} steps)`,
            color: seriesColor(index),
          }))}
          hidden={hidden}
          onToggle={toggle}
        />
        <label className="check-inline">
          <input type="checkbox" checked={showAll} onChange={(event) => setShowAll(event.target.checked)} />
          Show all {lanes.length} tactics
        </label>
      </div>
      <div className="swimlane-stage">
      <div className="swimlane-scroll">
        <svg
          width={width}
          height={height}
          role="group"
          aria-label="Attack sessions by tactic over time"
          className="swimlane-svg"
        >
          <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
            {laneKeys.map((key, index) => (
              <g key={key} data-lane={key}>
                <rect
                  x={0}
                  y={laneTop.get(key) ?? 0}
                  width={innerWidth}
                  height={laneHeight(key)}
                  className={index % 2 === 0 ? "lane-band lane-even" : "lane-band lane-odd"}
                />
                <text
                  x={-10}
                  y={(laneTop.get(key) ?? 0) + laneHeight(key) / 2}
                  textAnchor="end"
                  dominantBaseline="middle"
                  className="chart-text"
                >
                  {laneName(lanes, key)}
                </text>
              </g>
            ))}
            {ticks.map((tick) => (
              <g key={tick.getTime()} transform={`translate(${x(tick)},0)`}>
                <line y1={0} y2={total} className="chart-grid-line" />
                <text y={total + 20} textAnchor="middle" className="chart-text">
                  {formatShortTime(tick)}
                </text>
              </g>
            ))}
            {sessions.map((session, sessionIndex) => {
              const mine = points.filter((point) => point.session.id === session.id);
              if (mine.length < 2) return null;
              return (
                <polyline
                  key={session.id}
                  points={mine.map((point) => `${point.x},${point.y}`).join(" ")}
                  fill="none"
                  stroke={seriesColor(sessionIndex)}
                  strokeWidth={1.5}
                  strokeDasharray="4 3"
                  opacity={0.7}
                />
              );
            })}
            {points.map((point) => {
              const color = seriesColor(point.sessionIndex);
              const picked = selected?.session === point.session.id && selected.step === point.stepIndex;
              const label = `${point.session.id} step ${point.stepIndex + 1}: ${point.step.operation}, ${laneName(lanes, point.lane)}${point.step.refused ? ", refused" : ""}`;
              return (
                <g
                  key={`${point.session.id}-${point.stepIndex}`}
                  transform={`translate(${point.x},${point.y})`}
                  tabIndex={0}
                  role="button"
                  aria-label={label}
                  className="swimlane-step"
                  data-step={point.stepIndex}
                  data-session={point.session.id}
                  data-refused={point.step.refused ? "true" : "false"}
                  data-alert={point.step.rules.length > 0 ? "true" : "false"}
                  onMouseEnter={() => setHover(point)}
                  onMouseLeave={() => setHover(null)}
                  onFocus={() => setHover(point)}
                  onBlur={() => setHover(null)}
                  onClick={() => onSelect(picked ? null : { session: point.session.id, step: point.stepIndex })}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onSelect(picked ? null : { session: point.session.id, step: point.stepIndex });
                    }
                  }}
                >
                  {picked && <circle r={13} className="step-picked" />}
                  {point.step.rules.length > 0 && <circle r={10} fill="none" stroke={color} strokeWidth={2} />}
                  {point.step.refused ? (
                    <path d="M-6 -6 L6 6 M6 -6 L-6 6" className="step-refused" strokeWidth={3} strokeLinecap="round" />
                  ) : (
                    <circle r={6} fill={color} stroke="var(--surface)" strokeWidth={1.5} />
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </div>
        {hover && (
          <div
            className="swimlane-tip"
            style={{
              left: Math.min(Math.max(8, width - 300), Math.max(8, MARGIN.left + hover.x + 14)),
              top: MARGIN.top + hover.y + 14,
            }}
          >
            <ChartTooltip
              title={hover.step.operation}
              rows={[
                { label: "Session", value: hover.session.id, color: seriesColor(hover.sessionIndex) },
                { label: "Time", value: formatTime(hover.step.time) },
                { label: "Tactic", value: laneName(lanes, hover.lane) },
                { label: "Source IP", value: hover.step.source_ip || "\u2014" },
                { label: "Refused", value: hover.step.refused ? "yes" : "no" },
                { label: "Rules fired", value: hover.step.rules.join(", ") || "none" },
                { label: "Graph edges", value: hover.step.edges.join(", ") || "none" },
              ]}
            />
          </div>
        )}
      </div>
      <ul className="legend swimlane-key" aria-label="Marker key">
        <li>
          <span className="legend-btn">
            <svg width="22" height="22" aria-hidden="true">
              <circle cx="11" cy="11" r="6" className="key-dot" />
            </svg>
            step
          </span>
        </li>
        <li>
          <span className="legend-btn">
            <svg width="22" height="22" aria-hidden="true">
              <circle cx="11" cy="11" r="6" className="key-dot" />
              <circle cx="11" cy="11" r="10" fill="none" className="key-ring" strokeWidth="2" />
            </svg>
            a detection rule fired
          </span>
        </li>
        <li>
          <span className="legend-btn">
            <svg width="22" height="22" aria-hidden="true">
              <path d="M5 5 L17 17 M17 5 L5 17" className="step-refused" strokeWidth="3" strokeLinecap="round" />
            </svg>
            call refused
          </span>
        </li>
      </ul>
    </div>
  );
}
