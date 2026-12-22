import { useMemo } from "react";
import { Link } from "react-router";
import { useAutoResponse } from "../api/hooks";
import type { AutoLambda, AutoResponse as AutoData, AutoRule, RunFull, Stats, TimingGroup } from "../api/types";
import { useScan } from "../app/ScanContext";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { SEVERITY_COLOR, seriesColor } from "../charts/common";
import { Distribution, type DistGroup } from "../charts/Distribution";
import { LinesChart } from "../charts/LinesChart";
import { Waterfall } from "../charts/Waterfall";
import { Badge, MitreChips, SeverityBadge, StatusBadge } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { JsonTree } from "../components/JsonTree";
import { Tabs } from "../components/controls";
import { Async, Card, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { AttrTable } from "../graph/DetailPanel";
import { PipelineView } from "../pipeline/PipelineView";
import { dash, formatDuration, formatNumber, formatTime, severityRank, titleCase } from "../lib/format";
import { useQuery } from "../lib/params";
import { derivedColumns, runColumns } from "./runs/columns";
import { patternFacts, RunDetail } from "./runs/RunDetail";

const TABS = [
  { id: "pipeline", label: "Pipeline" },
  { id: "runs", label: "Runs" },
  { id: "rules", label: "Rules" },
  { id: "lambdas", label: "Lambdas" },
  { id: "timing", label: "Timing" },
  { id: "safeguards", label: "Safeguards" },
  { id: "queue", label: "Queue and undo" },
];

const ROUTE_COLOR: Record<string, string> = {
  remediate: "var(--chart-3)",
  approve: "var(--chart-2)",
  record: "var(--chart-8)",
  notify: "var(--chart-6)",
  failed: "var(--sev-critical)",
};

function tally<T>(items: T[], key: (item: T) => string): [string, number][] {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(key(item), (counts.get(key(item)) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

const bars = (entries: [string, number][], color: (key: string, index: number) => string, label: (key: string) => string = (k) => k): BarDatum[] =>
  entries.map(([key, value], index) => ({ key, label: label(key), value, color: color(key, index) }));

function ruleColumns(): Column<AutoRule>[] {
  return [
    { id: "id", header: "Rule", accessor: (r) => r.id, cell: (r) => <strong>{r.id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "18rem", cell: (r) => <Text value={r.title} /> },
    { id: "severity", header: "Severity", accessor: (r) => r.severity, kind: "enum", cell: (r) => <SeverityBadge value={r.severity} />, sortValue: (r) => severityRank(r.severity) },
    { id: "tactic", header: "Tactic", accessor: (r) => r.tactic, kind: "enum", cell: (r) => <Text value={r.tactic} /> },
    { id: "technique", header: "Technique", accessor: (r) => r.technique, kind: "enum", cell: (r) => <MitreChips techniques={r.techniques.filter((t) => t.id === r.technique)} /> },
    { id: "also", header: "Also", accessor: (r) => r.also.join(" "), cell: (r) => <MitreChips techniques={r.techniques.filter((t) => r.also.includes(t.id))} /> },
    { id: "action", header: "Action", accessor: (r) => r.action, kind: "enum", cell: (r) => <Text value={r.action} mono /> },
    { id: "declared_mode", header: "Declared mode", accessor: (r) => r.declared_mode, kind: "enum", cell: (r) => <StatusBadge value={r.declared_mode} />, help: "What the rule file asks for." },
    {
      id: "effective_mode",
      header: "Effective mode",
      accessor: (r) => r.effective_mode,
      kind: "enum",
      cell: (r) => <StatusBadge value={r.effective_mode} />,
      help: "What the plane does after the checks: a rule whose action has no Lambda only records, whatever its declared mode.",
    },
    { id: "effective_reason", header: "Why", accessor: (r) => r.effective_reason, width: "16rem", cell: (r) => <Text value={r.effective_reason} /> },
    { id: "delivery", header: "Delivery", accessor: (r) => r.delivery, kind: "enum", cell: (r) => <StatusBadge value={r.delivery} /> },
    { id: "predicate", header: "Predicate", accessor: (r) => r.predicate, cell: (r) => <Text value={r.predicate} mono /> },
    {
      id: "pattern",
      header: "Event pattern",
      accessor: (r) => {
        const facts = patternFacts(r.pattern);
        return `${facts.sources.join(", ")} ${facts.names.join(", ")}`.trim();
      },
      width: "20rem",
      cell: (r) => {
        const facts = patternFacts(r.pattern);
        return <Text value={r.pattern ? `${facts.sources.join(", ")}: ${facts.names.join(", ") || "any call"}` : ""} mono empty="none (read by the poll)" />;
      },
    },
    { id: "runs_seen", header: "Runs seen", accessor: (r) => r.runs_seen, kind: "number", align: "right" },
    { id: "lambda", header: "Lambda", accessor: (r) => r.lambda ?? "", kind: "enum", hidden: true, cell: (r) => <Text value={r.lambda} mono empty="none" /> },
    { id: "state", header: "Rule state", accessor: (r) => r.state, kind: "enum", hidden: true, cell: (r) => <Text value={r.state} /> },
    { id: "runs_in", header: "Runs in", accessor: (r) => r.runs_in.join(", "), hidden: true, cell: (r) => <Text value={r.runs_in.join(", ")} /> },
    { id: "needs", header: "Needs", accessor: (r) => r.needs.join(", "), hidden: true, cell: (r) => <Text value={r.needs.join(", ")} /> },
    { id: "file", header: "File", accessor: (r) => r.file, hidden: true, cell: (r) => <Text value={r.file} mono /> },
  ];
}

function lambdaColumns(): Column<AutoLambda>[] {
  return [
    { id: "action", header: "Action", accessor: (l) => l.action, cell: (l) => <Text value={l.action} mono /> },
    { id: "function", header: "Function", accessor: (l) => l.function, kind: "enum", cell: (l) => <Text value={l.function} mono /> },
    { id: "operation", header: "Operation", accessor: (l) => l.operation, cell: (l) => <Text value={l.operation} mono /> },
    { id: "summary", header: "What it does", accessor: (l) => l.summary, width: "22rem", cell: (l) => <Text value={l.summary} /> },
    { id: "rules", header: "Rules", accessor: (l) => l.rules.join(", "), cell: (l) => <Text value={l.rules.join(", ")} /> },
    { id: "runs", header: "Runs", accessor: (l) => l.runs, kind: "number", align: "right" },
    { id: "runs_done", header: "Runs done", accessor: (l) => l.runs_done, kind: "number", align: "right" },
    { id: "state", header: "State", accessor: (l) => l.state, hidden: false, cell: (l) => <Text value={l.state} mono /> },
    { id: "handler", header: "Handler", accessor: (l) => l.handler ?? "", hidden: true, cell: (l) => <Text value={l.handler} mono /> },
    { id: "timeout_s", header: "Timeout (s)", accessor: (l) => l.timeout_s, kind: "number", align: "right", hidden: true },
    { id: "memory_mb", header: "Memory (MB)", accessor: (l) => l.memory_mb, kind: "number", align: "right", hidden: true },
  ];
}

function RuleDrawer({ rule, runs, onClose, onRun }: { rule: AutoRule | null; runs: RunFull[]; onClose: () => void; onRun: (id: string) => void }) {
  const mine = rule ? runs.filter((run) => run.rule_id === rule.id) : [];
  const facts = patternFacts(rule?.pattern);
  return (
    <Drawer open={rule !== null} onClose={onClose} wide title={rule ? <><Text value={rule.id} /> {"\u00b7"} <Text value={rule.title} /></> : ""} subtitle={rule ? rule.file : undefined}>
      {rule && (
        <div className="stack" data-drawer-body="rule" data-rule-id={rule.id}>
          <div className="badge-row">
            <SeverityBadge value={rule.severity} />
            <StatusBadge value={rule.declared_mode} label={`declared ${rule.declared_mode}`} />
            <StatusBadge value={rule.effective_mode} label={`effective ${rule.effective_mode}`} />
            <StatusBadge value={rule.delivery} />
          </div>
          <p><Text value={rule.description} /></p>
          <FieldList>
            <Field label="Tactic"><Text value={rule.tactic} /></Field>
            <Field label="Technique"><MitreChips techniques={rule.techniques.filter((t) => t.id === rule.technique)} /></Field>
            <Field label="Also maps to"><MitreChips techniques={rule.techniques.filter((t) => rule.also.includes(t.id))} /></Field>
            <Field label="Response action"><Text value={rule.action} mono /></Field>
            <Field label="Remediation Lambda"><Text value={rule.lambda} mono empty="none: the action is only recorded" /></Field>
            <Field label="Declared mode">{rule.declared_mode}</Field>
            <Field label="Effective mode">{rule.effective_mode}</Field>
            <Field label="Why"><Text value={rule.effective_reason} /></Field>
            <Field label="Delivery">{rule.delivery}</Field>
            <Field label="Runs in"><Text value={rule.runs_in.join(", ")} /></Field>
            <Field label="Predicate"><Text value={rule.predicate} mono /></Field>
            <Field label="Needs"><Text value={rule.needs.join(", ")} empty="nothing else" /></Field>
            <Field label="Rule state"><Text value={rule.state} /></Field>
            <Field label="Event source"><Text value={facts.sources.join(", ")} mono empty="none (read by the poll)" /></Field>
            <Field label="Event names"><Text value={facts.names.join(", ")} mono empty="none (read by the poll)" /></Field>
            <Field label="Runs seen">{rule.runs_seen}</Field>
          </FieldList>
          <section>
            <h3>Event pattern</h3>
            {rule.pattern ? <JsonTree value={rule.pattern} defaultDepth={1} /> : <p className="muted">No EventBridge pattern: the poll function reads this rule's events.</p>}
          </section>
          <section>
            <h3>MITRE ATT&amp;CK basis</h3>
            <ul className="technique-list">
              {rule.techniques.map((t) => (
                <li key={t.id}>
                  <div className="technique-head"><MitreChips techniques={[t]} /><Text value={t.name} />{t.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{t.source}</Badge>}</div>
                  <p><Text value={t.basis} /></p>
                </li>
              ))}
            </ul>
          </section>
          <section>
            <h3>Runs of this rule ({mine.length})</h3>
            {mine.length === 0 ? (
              <p className="muted">No run in the file came from this rule.</p>
            ) : (
              <ul className="chips run-chips">
                {mine.map((run) => (
                  <li key={run.run_id}>
                    <button type="button" className="chip" onClick={() => onRun(run.run_id)} data-run-chip={run.run_id}><Text value={run.run_id} mono /></button>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section>
            <h3>Every field of the rule</h3>
            <JsonTree value={rule} defaultDepth={0} />
          </section>
        </div>
      )}
    </Drawer>
  );
}

function LambdaDrawer({ item, runs, onClose, onRule, onRun }: { item: AutoLambda | null; runs: RunFull[]; onClose: () => void; onRule: (id: string) => void; onRun: (id: string) => void }) {
  const mine = item ? runs.filter((run) => run.action === item.action) : [];
  return (
    <Drawer open={item !== null} onClose={onClose} wide title={item ? <Text value={item.function} mono /> : ""} subtitle={item ? <Text value={item.summary} /> : undefined}>
      {item && (
        <div className="stack" data-drawer-body="lambda" data-lambda={item.function}>
          <FieldList>
            <Field label="Action"><Text value={item.action} mono /></Field>
            <Field label="Function"><Text value={item.function} mono /></Field>
            <Field label="State machine state"><Text value={item.state} mono /></Field>
            <Field label="Operation"><Text value={item.operation} mono /></Field>
            <Field label="What it does"><Text value={item.summary} /></Field>
            <Field label="Handler"><Text value={item.handler} mono /></Field>
            <Field label="Timeout">{item.timeout_s ?? dash} s</Field>
            <Field label="Memory">{item.memory_mb ?? dash} MB</Field>
            <Field label="Runs">{item.runs} ({item.runs_done} done)</Field>
          </FieldList>
          <section>
            <h3>Rules that call it ({item.rules.length})</h3>
            <ul className="chips">
              {item.rules.map((id) => (
                <li key={id}>
                  <button type="button" className="chip" onClick={() => onRule(id)} data-rule-chip={id}>{id}</button>
                </li>
              ))}
            </ul>
          </section>
          <section>
            <h3>Runs ({mine.length})</h3>
            {mine.length === 0 ? (
              <p className="muted">No run used this action.</p>
            ) : (
              <ul className="chips run-chips">
                {mine.map((run) => (
                  <li key={run.run_id}>
                    <button type="button" className="chip" onClick={() => onRun(run.run_id)} data-run-chip={run.run_id}><Text value={run.run_id} mono /></button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </Drawer>
  );
}

const statCell = (stats: Stats | null | undefined, key: keyof Stats) => (stats ? (key === "n" ? formatNumber(stats.n) : formatDuration(stats[key] as number | undefined)) : dash);

function IntervalStats({ data }: { data: AutoData }) {
  const names = data.pipeline.intervals.map((interval) => interval.name);
  const rows: { key: string; name: string; group: string; stats: Stats | null | undefined; text: string }[] = [];
  for (const interval of data.pipeline.intervals) {
    rows.push({ key: `${interval.name}-all`, name: interval.name, group: "all runs", stats: data.timing.intervals[interval.name], text: interval.text });
    for (const [delivery, stats] of Object.entries(data.timing.intervals_by_delivery[interval.name] ?? {})) {
      rows.push({ key: `${interval.name}-${delivery}`, name: interval.name, group: delivery, stats, text: "" });
    }
  }
  return (
    <div className="table-scroll">
      <table className="table stat-table" data-list="interval-stats" aria-label="Statistics of the four intervals">
        <thead>
          <tr>
            <th scope="col">Interval</th>
            <th scope="col">Runs</th>
            {["n", "mean", "median", "p95", "min", "max"].map((name) => (
              <th key={name} scope="col" className="num">{name}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key} data-interval-row={row.key} data-names={names.length}>
              <th scope="row"><Text value={row.name} /></th>
              <td>{row.group}</td>
              {(["n", "mean", "median", "p95", "min", "max"] as const).map((key) => (
                <td key={key} className="num">{statCell(row.stats, key)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function groupsOf(runs: RunFull[], by: Record<string, TimingGroup>, field: "mttd_s" | "mttr_s", pick: (run: RunFull) => string): DistGroup[] {
  const stats = field === "mttd_s" ? "mttd" : "mttr";
  return Object.keys(by).map((key, index) => ({
    key,
    label: titleCase(key),
    color: seriesColor(index),
    stats: by[key]?.[stats] ?? null,
    points: runs
      .filter((run) => pick(run) === key && run[field] !== null)
      .map((run) => ({
        key: run.run_id,
        value: run[field] as number,
        title: run.run_id,
        lines: [
          { label: "Rule", value: run.rule_id },
          { label: "Severity", value: run.severity },
          { label: "Delivery", value: run.delivery },
          { label: "Mode", value: run.mode },
          { label: "Status", value: run.status },
        ],
      })),
  }));
}

function TimingTab({ data, onRun }: { data: AutoData; onRun: (id: string) => void }) {
  const t = data.timing;
  const ordered = [...t.over_time].sort((a, b) => (a.time ?? "").localeCompare(b.time ?? ""));
  return (
    <>
      <MetricGrid>
        <Metric id="t-mttd-median" label="MTTD median" value={t.mttd ? formatDuration(t.mttd.median) : dash} sub={t.mttd ? `p95 ${formatDuration(t.mttd.p95)}, n ${t.mttd.n}` : undefined} />
        <Metric id="t-mttr-median" label="MTTR median" value={t.mttr ? formatDuration(t.mttr.median) : dash} sub={t.mttr ? `p95 ${formatDuration(t.mttr.p95)}, n ${t.mttr.n}` : "no run reached t4"} />
        <Metric id="t-slowest" label="Slowest interval" value={t.slowest_interval ? t.slowest_interval.name : dash} text sub={t.slowest_interval ? `median ${formatDuration(t.slowest_interval.median_s)}` : undefined} />
        <Metric id="t-aim" label="Aim" value={formatDuration(t.aim_s)} sub="MTTD target of the project" />
        <Metric id="t-within-aim" label="Runs within the aim" value={`${t.over_time.filter((r) => r.mttd_s !== null && r.mttd_s <= t.aim_s).length} of ${t.over_time.filter((r) => r.mttd_s !== null).length}`} text sub="MTTD at or under the aim" />
      </MetricGrid>
      <section className="grid-2" aria-label="Distributions by delivery">
        <Card title="MTTD by delivery" subtitle="Events through EventBridge (regional) arrive in seconds; the poll (global) reads CloudTrail every minute. Click a dot to open the run.">
          <Distribution groups={groupsOf(data.runs, t.by_delivery, "mttd_s", (r) => r.delivery)} ariaLabel="MTTD by delivery" onSelect={onRun} />
        </Card>
        <Card title="MTTR by delivery" subtitle="Only runs that reached t4 (the change was verified) have an MTTR.">
          <Distribution groups={groupsOf(data.runs, t.by_delivery, "mttr_s", (r) => r.delivery)} ariaLabel="MTTR by delivery" onSelect={onRun} />
        </Card>
      </section>
      <section className="grid-2" aria-label="Distributions by mode">
        <Card title="MTTD by mode" subtitle="Mode is what the rule asks for: auto, human (waits for approval) or record only.">
          <Distribution groups={groupsOf(data.runs, t.by_mode, "mttd_s", (r) => r.mode)} ariaLabel="MTTD by mode" onSelect={onRun} />
        </Card>
        <Card title="MTTR by mode" subtitle="A run waiting for a person has no MTTR until it is approved and verified.">
          <Distribution groups={groupsOf(data.runs, t.by_mode, "mttr_s", (r) => r.mode)} ariaLabel="MTTR by mode" onSelect={onRun} />
        </Card>
      </section>
      <section className="grid-2" aria-label="Intervals">
        <Card title="The four intervals, end to end (median)" subtitle="Each bar starts where the one before ended. The sum is the median MTTR.">
          {t.waterfall_median.length === 0 ? (
            <p className="muted">There are no runs to take medians of.</p>
          ) : (
            <Waterfall intervals={t.waterfall_median} ariaLabel="Median of the four intervals" caption="Medians over all runs that have each interval, so the bars can add up to more or less than the median MTTR." />
          )}
        </Card>
        <Card title="Runs over time" subtitle="MTTD and MTTR of each run in the order of t0. Hover for the run.">
          <LinesChart
            ariaLabel="MTTD and MTTR of each run over time"
            series={[
              { key: "mttd", label: "MTTD (s)", color: "var(--chart-1)" },
              { key: "mttr", label: "MTTR (s)", color: "var(--chart-2)" },
            ]}
            points={ordered.map((run, index) => ({
              label: `#${index + 1}`,
              title: run.run_id,
              note: `${formatTime(run.time)}, ${run.delivery}, ${run.mode}, ${run.status}`,
              values: { mttd: run.mttd_s, mttr: run.mttr_s },
            }))}
            leftLabel="seconds"
          />
        </Card>
      </section>
      <Card title="Statistics of each interval" subtitle="All runs, then split by how the event was delivered.">
        <IntervalStats data={data} />
        <ul className="plain-list interval-defs">
          {data.pipeline.intervals.map((interval) => (
            <li key={interval.name}>
              <strong>{interval.name}</strong> ({interval.from} to {interval.to}): <Text value={interval.text} />
            </li>
          ))}
        </ul>
      </Card>
    </>
  );
}

function SafeguardsTab({ data }: { data: AutoData }) {
  const settings = data.safeguards.settings;
  return (
    <>
      <Card title="Safeguards" subtitle="What stops the plane from doing harm. Each one is enforced in the Lambdas and the state machine, not in this page.">
        <div className="table-scroll">
          <table className="table stat-table" data-list="safeguards" aria-label="Safeguards">
            <thead>
              <tr>
                <th scope="col">Safeguard</th>
                <th scope="col">Configured value</th>
                <th scope="col">What it does</th>
              </tr>
            </thead>
            <tbody>
              {data.safeguards.items.map((item) => (
                <tr key={item.id} data-safeguard={item.id}>
                  <th scope="row"><Text value={item.name} /></th>
                  <td><Text value={item.value} mono /></td>
                  <td><Text value={item.text} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted"><Text value={data.safeguards.source} /></p>
      </Card>
      <Card title="Settings" subtitle="The defaults the response plane starts with.">
        <AttrTable attrs={settings} label="Response plane settings" />
      </Card>
    </>
  );
}

function QueueTab({ data }: { data: AutoData }) {
  const { link } = useScan();
  const columns = (kind: "queue" | "undo"): Column<RunFull>[] => [
    { id: "run_id", header: "Run", accessor: (r) => r.run_id, cell: (r) => <Text value={r.run_id} mono /> },
    { id: "rule_id", header: "Rule", accessor: (r) => r.rule_id, kind: "enum", cell: (r) => <strong>{r.rule_id}</strong> },
    { id: "severity", header: "Severity", accessor: (r) => r.severity, kind: "enum", cell: (r) => <SeverityBadge value={r.severity} />, sortValue: (r) => severityRank(r.severity) },
    { id: "resource", header: "Resource", accessor: (r) => r.resource, width: "14rem", cell: (r) => <Text value={r.resource} mono /> },
    { id: "action", header: "Action", accessor: (r) => r.action, kind: "enum", cell: (r) => <Text value={r.action} mono /> },
    { id: "status", header: "Status", accessor: (r) => r.status, kind: "enum", cell: (r) => <StatusBadge value={r.status} /> },
    { id: "patch", header: kind === "queue" ? "Patch id" : "Undo patch id", accessor: (r) => (kind === "queue" ? r.patch_id : r.undo_patch_id), cell: (r) => <Text value={kind === "queue" ? r.patch_id : r.undo_patch_id} mono /> },
    { id: "time", header: "t2 alerted", accessor: (r) => r.t2 ?? "", kind: "date", cell: (r) => formatTime(r.t2) },
    {
      id: "open",
      header: "Act on it",
      accessor: (r) => r.run_id,
      cell: (r) => (
        <Link className="btn btn-small" to={link(`/response?open=${encodeURIComponent(r.run_id)}`)} data-link="response">
          {kind === "queue" ? "Approve or deny" : "Undo"} on Response
        </Link>
      ),
    },
  ];
  return (
    <>
      <p className="banner banner-info panel-banner" data-panel="read-only">
        This tab is read-only. Approve, Deny and Undo are on the <Link to={link("/response")}>Response page</Link>, the only page that can change the account. <Text value={data.executor_note} />
      </p>
      <Card title={`Waiting for approval (${data.queue.length})`}>
        <DataTable id="auto-queue" label="Runs waiting for approval" rows={data.queue} columns={columns("queue")} rowKey={(r) => r.run_id} pageSize={10} emptyText="Nothing is waiting for approval." />
      </Card>
      <Card title={`Can be undone (${data.undoable.length})`}>
        <DataTable id="auto-undo" label="Runs that can be undone" rows={data.undoable} columns={columns("undo")} rowKey={(r) => r.run_id} pageSize={10} emptyText="No run has an undo record that can still be used." />
      </Card>
    </>
  );
}

function AutoBody({ data }: { data: AutoData }) {
  const query = useQuery();
  const tab = query.get("tab", "pipeline");
  const runId = query.get("run") || null;
  const ruleId = query.get("rule") || null;
  const lambdaName = query.get("lambda") || null;
  const route = query.get("route");
  const run = data.runs.find((item) => item.run_id === runId) ?? null;
  const shownRun = data.runs.find((item) => item.run_id === query.get("show")) ?? null;
  const rule = data.rules.find((item) => item.id === ruleId) ?? null;
  const lambda = data.lambdas.find((item) => item.action === lambdaName) ?? null;
  const openRun = (id: string) => query.set({ run: id }, false);
  const filteredRuns = useMemo(() => (route ? data.runs.filter((item) => item.effective_route === route) : data.runs), [data.runs, route]);
  const runTable = useMemo(() => [...runColumns<RunFull>(), ...derivedColumns()], []);
  const timedCount = data.pipeline.nodes.filter((node) => node.timed).length;
  return (
    <>
      <MetricGrid>
        <Metric id="runs" label="Runs" value={formatNumber(data.counts.runs)} />
        <Metric id="rules" label="Detection rules" value={formatNumber(data.counts.rules)} sub={`${data.counts.rules_record_only} only record`} />
        <Metric id="lambdas" label="Remediation Lambdas" value={formatNumber(data.counts.lambdas)} sub={`${data.counts.manual_actions} actions are manual`} />
        <Metric id="states" label="State machine states" value={formatNumber(data.pipeline.state_count)} sub={`${data.pipeline.front_count} entry nodes`} />
        <Metric id="timed" label="Timed nodes" value={formatNumber(timedCount)} sub="end one of the four intervals" />
        <Metric id="awaiting" label="Awaiting approval" value={formatNumber(data.queue.length)} tone={data.queue.length > 0 ? "warn" : "ok"} />
        <Metric id="undoable" label="Can be undone" value={formatNumber(data.undoable.length)} />
      </MetricGrid>
      <Tabs label="Auto-response views" value={tab} onChange={(id) => query.set({ tab: id === "pipeline" ? null : id, run: null, rule: null, lambda: null, route: null }, false)} tabs={TABS.map((item) => ({ ...item, count: item.id === "runs" ? data.runs.length : item.id === "rules" ? data.rules.length : item.id === "lambdas" ? data.lambdas.length : item.id === "queue" ? data.queue.length + data.undoable.length : undefined }))} />
      {tab === "pipeline" && (
        <Card title="Pipeline" subtitle="EventBridge and the poll Lambda feed the queue and the ingest Lambda, which starts the Step Functions state machine. Medians and p95 are of the interval each timed node ends; pick one run in Show for its own times and route." id="pipeline-card">
          <PipelineView pipeline={data.pipeline} runs={data.runs} onOpenRun={openRun} shownRun={shownRun} onShowRun={(id) => query.set({ show: id }, false)} />
        </Card>
      )}
      {tab === "runs" && (
        <>
          <section className="grid-3" aria-label="Run charts">
            <Card title="Route taken" subtitle="Click a bar to filter. Worked out from each run's status and times.">
              <BarsChart data={bars(tally(data.runs, (r) => r.effective_route), (k) => ROUTE_COLOR[k] ?? "var(--chart-8)", titleCase)} unit="runs" ariaLabel="Runs by route taken" selected={new Set(route ? [route] : [])} onSelect={(key) => query.set({ route: route === key ? null : key })} />
            </Card>
            <Card title="By rule">
              <BarsChart orientation="rows" data={bars(tally(data.runs, (r) => r.rule_id), (_k, i) => seriesColor(i))} unit="runs" ariaLabel="Runs by rule" />
            </Card>
            <Card title="By severity">
              <BarsChart data={bars(tally(data.runs, (r) => r.severity).sort((a, b) => severityRank(a[0]) - severityRank(b[0])), (k) => SEVERITY_COLOR[k] ?? "var(--sev-info)")} unit="runs" ariaLabel="Runs by severity" />
            </Card>
          </section>
          <Card title="Runs" subtitle={`${formatNumber(filteredRuns.length)} of ${formatNumber(data.runs.length)} shown. The state path is worked out from the status: the file does not record each state.`}>
            <DataTable
              id="auto-runs"
              label="All runs"
              rows={filteredRuns}
              columns={runTable}
              rowKey={(r) => r.run_id}
              selectedKey={runId}
              onRowClick={(row) => openRun(row.run_id)}
              initialSort={{ column: "t0", dir: "desc" }}
              pageSize={25}
              exportName="auto-response-runs"
            />
          </Card>
        </>
      )}
      {tab === "rules" && (
        <>
          <section className="grid-3" aria-label="Rule charts">
            <Card title="Effective mode" subtitle="What the plane does after the checks">
              <BarsChart data={bars(tally(data.rules, (r) => r.effective_mode), (k) => (k === "auto" ? "var(--chart-3)" : k === "human" ? "var(--chart-2)" : "var(--chart-8)"), titleCase)} unit="rules" ariaLabel="Rules by effective mode" />
            </Card>
            <Card title="Declared mode" subtitle="What the rule files ask for">
              <BarsChart data={bars(tally(data.rules, (r) => r.declared_mode), (k) => (k === "auto" ? "var(--chart-3)" : k === "human" ? "var(--chart-2)" : "var(--chart-8)"), titleCase)} unit="rules" ariaLabel="Rules by declared mode" />
            </Card>
            <Card title="By severity">
              <BarsChart data={bars(tally(data.rules, (r) => r.severity).sort((a, b) => severityRank(a[0]) - severityRank(b[0])), (k) => SEVERITY_COLOR[k] ?? "var(--sev-info)")} unit="rules" ariaLabel="Rules by severity" />
            </Card>
          </section>
          <Card title={`Detection rules (${data.rules.length})`} subtitle="Click a rule for its event pattern, techniques and runs.">
            <DataTable id="rules" label="Detection rules" rows={data.rules} columns={ruleColumns()} rowKey={(r) => r.id} selectedKey={ruleId} onRowClick={(row) => query.set({ rule: row.id }, false)} initialSort={{ column: "id", dir: "asc" }} pageSize={25} exportName="detection-rules" />
          </Card>
        </>
      )}
      {tab === "lambdas" && (
        <>
          <Card title="Runs per Lambda" subtitle={`Each action has one Lambda. ${data.lambdas.filter((l) => l.runs === 0).length} of the ${data.lambdas.length} Lambdas have no run; nine other actions have none and are only recorded.`}>
            {data.lambdas.some((l) => l.runs > 0) ? (
              <BarsChart orientation="rows" data={bars(data.lambdas.filter((l) => l.runs > 0).map((l) => [l.function, l.runs] as [string, number]), (_k, i) => seriesColor(i))} unit="runs" ariaLabel="Runs per remediation Lambda" />
            ) : (
              <p className="muted">No run used a remediation Lambda.</p>
            )}
          </Card>
          <Card title={`Remediation Lambdas (${data.lambdas.length})`} subtitle="Click a Lambda for its handler, limits, rules and runs.">
            <DataTable id="lambdas" label="Remediation Lambdas" rows={data.lambdas} columns={lambdaColumns()} rowKey={(l) => l.action} selectedKey={lambdaName} onRowClick={(row) => query.set({ lambda: row.action }, false)} initialSort={{ column: "action", dir: "asc" }} pageSize={25} exportName="remediation-lambdas" />
          </Card>
        </>
      )}
      {tab === "timing" && <TimingTab data={data} onRun={openRun} />}
      {tab === "safeguards" && <SafeguardsTab data={data} />}
      {tab === "queue" && <QueueTab data={data} />}
      <Drawer open={run !== null} onClose={() => query.set({ run: null }, false)} wide title={run ? <Text value={run.run_id} mono /> : ""} subtitle={run ? <Text value={`${run.rule_id} ${run.title}`} /> : undefined}>
        {run && <RunDetail run={run} where="auto-response" onShowOnPipeline={() => query.set({ tab: null, run: null, show: run.run_id }, false)} />}
      </Drawer>
      <RuleDrawer rule={rule} runs={data.runs} onClose={() => query.set({ rule: null }, false)} onRun={(id) => query.set({ rule: null, run: id }, false)} />
      <LambdaDrawer item={lambda} runs={data.runs} onClose={() => query.set({ lambda: null }, false)} onRule={(id) => query.set({ lambda: null, tab: "rules", rule: id }, false)} onRun={(id) => query.set({ lambda: null, run: id }, false)} />
    </>
  );
}

export function AutoResponse() {
  const state = useAutoResponse();
  return (
    <>
      <PageHeader title="Auto-response" subtitle="The second mechanism: Lambda functions and a Step Functions state machine that fix findings in AWS on their own, inside the safeguards." />
      <Async state={state} what="the auto-response data">
        {(data) => (
          <>
            {!data.available && (
              <p className="banner banner-warn panel-banner" role="status" data-panel="no-runs">
                <span>
                  <strong>No runs in this workspace. </strong>
                  <Text value={data.reason ?? "There is no responses.json."} /> The pipeline, rules and Lambdas come from the repository; save the runs as <code>responses.json</code> to see timing and
                  per-run details.
                </span>
              </p>
            )}
            <AutoBody data={data} />
          </>
        )}
      </Async>
    </>
  );
}
