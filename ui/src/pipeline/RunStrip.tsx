import type { RunFull } from "../api/types";
import { Waterfall } from "../charts/Waterfall";
import { Badge, type Tone } from "../components/Badge";
import { Text } from "../components/Text";
import { formatDuration, formatTime } from "../lib/format";
import { runRoute, runTimes, type RouteKind } from "./runMode";

const ROUTE_TONE: Record<RouteKind, Tone> = { auto: "ok", human: "note", notify: "muted", safeguard: "warn" };

/**
 * What the pipeline diagram shows for one run, in words and numbers: its route, its five times, its four
 * intervals and MTTD and MTTR. A time or interval the file does not hold says "not recorded", never a zero.
 */
export function RunStrip({ run, onClear }: { run: RunFull; onClear: () => void }) {
  const route = runRoute(run);
  const times = runTimes(run);
  return (
    <section className="run-strip" data-run-strip={run.run_id} aria-label={`Run ${run.run_id} on the pipeline`}>
      <header className="run-strip-head">
        <h3>
          <Text value={run.run_id} mono /> <Text value={run.title} />
        </h3>
        <div className="badge-row">
          <Badge tone={ROUTE_TONE[route.kind]} title="How the Decide step sent this run">
            <span data-run-route={route.kind}>{route.label}</span>
          </Badge>
          <Badge tone="note">{run.delivery}</Badge>
          <Badge tone="muted">{run.status}</Badge>
        </div>
        <button type="button" className="btn btn-small" onClick={onClear} data-action="all-runs">
          Back to all runs
        </button>
      </header>
      <p data-run-route-detail>
        <strong>{route.label}:</strong> <Text value={route.detail} />. Rule <Text value={run.rule_id} mono />, action <Text value={run.action} mono />,
        severity <Text value={run.severity} />. The route and the state path are worked out from the run&apos;s status and times: the file does not record each state.
      </p>
      <p data-run-about>
        Resource <Text value={run.resource} mono empty="not recorded" />. <Text value={run.detail} empty="No detail was recorded for this run." />
      </p>
      <ol className="run-times" aria-label="The five times of the run">
        {times.map((time) => (
          <li key={time.key} data-run-time={time.key} data-recorded={time.value ? "true" : "false"}>
            <span className="run-time-key">
              {time.key} {time.label}
            </span>
            <span className="run-time-value">{time.value ? formatTime(time.value) : "not recorded"}</span>
          </li>
        ))}
      </ol>
      <ul className="run-intervals" aria-label="The four intervals and the two totals">
        {run.intervals.map((item) => (
          <li key={item.name} data-run-interval={item.name} data-recorded={item.seconds === null ? "false" : "true"}>
            <span className="run-time-key">
              {item.name} ({item.from} to {item.to})
            </span>
            <span className="run-time-value">{item.seconds === null ? "no time" : formatDuration(item.seconds)}</span>
          </li>
        ))}
        <li data-run-metric="mttd" data-recorded={run.mttd_s === null ? "false" : "true"}>
          <span className="run-time-key">MTTD (t2 − t0)</span>
          <span className="run-time-value">{run.mttd_s === null ? "no time" : formatDuration(run.mttd_s)}</span>
        </li>
        <li data-run-metric="mttr" data-recorded={run.mttr_s === null ? "false" : "true"}>
          <span className="run-time-key">MTTR (t4 − t0)</span>
          <span className="run-time-value">{run.mttr_s === null ? "no time (t4 not reached)" : formatDuration(run.mttr_s)}</span>
        </li>
      </ul>
      <details className="run-waterfall" data-run-waterfall>
        <summary>The four intervals as a waterfall</summary>
        <Waterfall intervals={run.intervals} ariaLabel={`Intervals of ${run.run_id}`} />
      </details>
    </section>
  );
}
