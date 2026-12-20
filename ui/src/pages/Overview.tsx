import { Link, useNavigate } from "react-router";
import { useOverview } from "../api/hooks";
import type { Counts, Overview as OverviewData, TopPath } from "../api/types";
import { useScan } from "../app/ScanContext";
import { BandBadge, Badge, MitreChips, StatusBadge } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Async, Card, EmptyState, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { SEVERITY_COLOR, SERIES } from "../charts/common";
import { LinesChart } from "../charts/LinesChart";
import { formatNumber, formatPercent, formatScore, formatShortTime, formatTime, formatUsd, SEVERITY_ORDER } from "../lib/format";

const BAND_COLORS = SEVERITY_COLOR;

function severityBars(counts: Counts, label: (key: string) => string = (key) => key): BarDatum[] {
  return SEVERITY_ORDER.filter((key) => key in counts).map((key) => ({
    key,
    label: label(key),
    value: counts[key] ?? 0,
    color: SEVERITY_COLOR[key] ?? "var(--sev-info)",
  }));
}

function countBars(counts: Counts, color: string, limit = 12): BarDatum[] {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([key, value]) => ({ key, label: key, value, color }));
}

/** The band a score falls in: 75 and up critical, 50 high, 25 medium, else low. */
function bandOf(score: number): string {
  return score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}

const topPathColumns = (): Column<TopPath>[] => [
  { id: "rank", header: "Rank", accessor: (r) => r.rank, kind: "number", align: "right", width: "4rem" },
  { id: "score", header: "Score", accessor: (r) => r.score, kind: "number", align: "right", cell: (r) => <strong>{formatScore(r.score)}</strong> },
  { id: "band", header: "Band", accessor: (r) => r.band, kind: "enum", cell: (r) => <BandBadge value={r.band} />, sortValue: (r) => SEVERITY_ORDER.indexOf(r.band as never) },
  { id: "route", header: "Route", accessor: (r) => r.route, cell: (r) => <Text value={r.route} />, width: "18rem" },
  { id: "hops", header: "Hops", accessor: (r) => r.hops, kind: "number", align: "right" },
  { id: "conditional", header: "Conditional", accessor: (r) => r.conditional, kind: "enum", cell: (r) => (r.conditional ? <Badge tone="warn">conditional</Badge> : <span className="text-empty">no</span>) },
  { id: "entry", header: "Entry", accessor: (r) => r.entry, cell: (r) => <Text value={r.entry} /> },
  { id: "target", header: "Target", accessor: (r) => r.target, cell: (r) => <Text value={r.target} /> },
  { id: "entry_kind", header: "Entry kind", accessor: (r) => r.entry_kind, kind: "enum", hidden: true },
  { id: "target_kind", header: "Target kind", accessor: (r) => r.target_kind, kind: "enum", hidden: true },
  {
    id: "techniques",
    header: "MITRE ATT&CK",
    accessor: (r) => r.techniques.map((t) => t.id).join(" "),
    cell: (r) => <MitreChips techniques={r.techniques} />,
    width: "12rem",
  },
  { id: "path_id", header: "Path id", accessor: (r) => r.path_id, hidden: true, cell: (r) => <Text value={r.path_id} mono /> },
];

function Hygiene({ data }: { data: OverviewData["hygiene"] }) {
  if (!data.available) {
    return (
      <Card title="Cost hygiene" subtitle="What is still billable in the account">
        <EmptyState title="No hygiene data in this workspace">
          Run <code>pathtrace sweep</code> to write <code>hygiene.json</code>; this panel then lists the billable
          resources left behind and this month&apos;s spend.
        </EmptyState>
      </Card>
    );
  }
  const spend = data.spend ?? null;
  const services = Object.entries(spend?.by_service ?? {}).sort((a, b) => b[1] - a[1]);
  const percent = spend?.percent ?? 0;
  const tone = spend?.over_budget ? "critical" : percent >= 80 ? "high" : "low";
  return (
    <section className="grid-2" aria-label="Cost hygiene" data-panel="hygiene">
      <Card
        title="Cost hygiene"
        subtitle={`Checked ${formatTime(data.checked_at)}`}
        actions={<Badge tone={(data.resources?.length ?? 0) === 0 ? "ok" : "warn"}>{data.resources?.length ?? 0} billable</Badge>}
      >
        <MetricGrid>
          <Metric label="Billable now" value={formatUsd(data.billable_now_usd)} sub="per month, resources below" tone={(data.billable_now_usd ?? 0) > 0 ? "high" : "ok"} />
          <Metric label="Month to date" value={formatUsd(spend?.month_to_date_usd)} sub={spend ? `of ${formatUsd(spend.budget_usd)} budget` : "no spend data"} />
        </MetricGrid>
        {spend && (
          <div className="budget-wrap">
            <div className="budget-line">
              <span>Budget used</span>
              <strong>{formatPercent(percent, 1)}</strong>
            </div>
            <div className="budget" role="progressbar" aria-label="Budget used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, percent)} data-over={spend.over_budget}>
              <div className="budget-fill" style={{ width: `${Math.min(100, percent)}%`, background: `var(--sev-${tone})` }} />
            </div>
          </div>
        )}
        <DataTable
          id="hygiene-resources"
          label="Billable resources"
          rows={data.resources ?? []}
          rowKey={(r) => `${r.type}:${r.id}`}
          pageSize={10}
          emptyText="Nothing billable is left running."
          columns={[
            { id: "type", header: "Type", accessor: (r) => r.type, kind: "enum" },
            { id: "id", header: "Id", accessor: (r) => r.id, cell: (r) => <Text value={r.id} mono /> },
            { id: "region", header: "Region", accessor: (r) => r.region, kind: "enum" },
            { id: "monthly_cost_usd", header: "USD / month", accessor: (r) => r.monthly_cost_usd, kind: "number", align: "right", cell: (r) => formatUsd(r.monthly_cost_usd) },
            { id: "note", header: "Note", accessor: (r) => r.note, cell: (r) => <Text value={r.note} /> },
          ]}
        />
      </Card>
      <Card title="Spend by service" subtitle="Month to date, USD">
        {services.length === 0 ? (
          <EmptyState title="No spend recorded" />
        ) : (
          <BarsChart
            orientation="rows"
            unit="USD"
            ariaLabel="Spend by service in US dollars"
            data={services.map(([key, value], index) => ({ key, label: key, value, color: SERIES[index % SERIES.length] ?? "var(--chart-1)" }))}
          />
        )}
      </Card>
    </section>
  );
}

function OverviewBody({ o }: { o: OverviewData }) {
  const { link } = useScan();
  const navigate = useNavigate();
  const critical = o.findings_by_severity.critical ?? 0;
  const high = o.findings_by_severity.high ?? 0;
  const runs = o.runs;
  const trend = o.trend.map((point) => ({
    label: formatShortTime(point.collected_at ?? point.scan),
    title: point.scan,
    note: point.collected_at ? formatTime(point.collected_at) : undefined,
    values: {
      findings: point.findings,
      critical_findings: point.critical_findings,
      paths: point.paths,
      top_score: point.top_score,
    },
  }));
  const histogram: BarDatum[] = o.score_histogram.map((bin) => ({
    key: `${bin.from}`,
    label: `${bin.from}`,
    title: `Score ${bin.from} to ${bin.to}`,
    value: bin.count,
    color: BAND_COLORS[bandOf(bin.from)] ?? "var(--chart-1)",
    lines: [{ label: "Band at the bottom of the bin", value: bandOf(bin.from) }],
  }));
  return (
    <>
      <MetricGrid>
        <Metric id="findings" label="Findings" value={formatNumber(o.findings)} sub={`${critical} critical, ${high} high`} to={link("/findings")} />
        <Metric id="critical" label="Critical findings" value={formatNumber(critical)} tone={critical > 0 ? "critical" : "ok"} to={link("/findings", { severity: "critical" })} />
        <Metric id="paths" label="Attack paths" value={formatNumber(o.paths)} sub={`top score ${formatScore(o.top_score)}`} to={link("/paths")} />
        <Metric id="conditional" label="Conditional paths" value={formatNumber(o.conditional_paths)} sub="need a condition to hold" />
        <Metric id="checks" label="Checks run" value={`${o.checks_run} of ${o.checks_total}`} sub={`${o.checks_skipped} skipped`} to={link("/findings", { tab: "catalogue" })} />
        <Metric id="collected" label="Collected" value={formatTime(o.collected_at).slice(0, 10)} sub={formatTime(o.collected_at).slice(11)} />
        <Metric id="region" label="Region" value={o.region ?? "\u2014"} text />
        <Metric id="graph" label="Account graph" value={`${formatNumber(o.nodes)} nodes`} sub={`${formatNumber(o.edges)} edges`} />
        <Metric
          id="runs"
          label="Response runs"
          value={runs.available ? formatNumber(runs.total) : "\u2014"}
          sub={runs.available ? `${runs.awaiting_approval ?? 0} waiting for approval` : "no responses.json"}
          tone={(runs.awaiting_approval ?? 0) > 0 ? "warn" : undefined}
          to={link("/response")}
        />
        <Metric
          id="mitre"
          label="ATT&CK coverage"
          value={`${o.mitre.covered} of ${o.mitre.techniques}`}
          sub={`${formatPercent(o.mitre.percent, 1)} of IaaS techniques, v${o.mitre.version}`}
          to={link("/mitre")}
        />
      </MetricGrid>

      <section className="grid-3" aria-label="Findings and paths by severity">
        <Card title="Findings by severity" subtitle="Click a bar to open those findings">
          <BarsChart
            data={severityBars(o.findings_by_severity)}
            unit="findings"
            ariaLabel="Findings by severity"
            onSelect={(key) => navigate(link("/findings", { severity: key }))}
          />
        </Card>
        <Card title="Paths by band" subtitle="Score bands: 75 and up critical, 50 high, 25 medium">
          <BarsChart
            data={severityBars(o.paths_by_band_all)}
            unit="paths"
            ariaLabel="Attack paths by band"
            onSelect={(key) => navigate(link("/paths", { band: key }))}
          />
        </Card>
        <Card title="Path score distribution" subtitle="Paths per 10 points of score; a label is where its bar starts">
          <BarsChart data={histogram} unit="paths" ariaLabel="Histogram of attack path scores" />
        </Card>
      </section>

      <section className="grid-2" aria-label="Trend and breakdowns">
        <Card title="Trend across scans" subtitle="Hover a point to see every value for that scan">
          {trend.length === 0 ? (
            <EmptyState title="No scans to compare" />
          ) : (
            <LinesChart
              ariaLabel="Findings, critical findings, paths and top score across scans"
              points={trend}
              leftLabel="count"
              rightLabel="score"
              series={[
                { key: "findings", label: "Findings", color: "var(--chart-1)" },
                { key: "critical_findings", label: "Critical findings", color: "var(--sev-critical)" },
                { key: "paths", label: "Attack paths", color: "var(--chart-3)" },
                { key: "top_score", label: "Top path score", color: "var(--chart-2)", axis: "right" },
              ]}
            />
          )}
        </Card>
        <Card title="Findings by CIS area" subtitle="Click a bar to filter the findings">
          <BarsChart
            orientation="rows"
            data={countBars(o.findings_by_cis_area, "var(--chart-1)")}
            unit="findings"
            ariaLabel="Findings by CIS area"
            onSelect={(key) => navigate(link("/findings", { area: key }))}
          />
        </Card>
      </section>

      <section className="grid-2" aria-label="Breakdowns">
        <Card title="Findings by service">
          <BarsChart
            orientation="rows"
            data={countBars(o.findings_by_service, "var(--chart-6)")}
            unit="findings"
            ariaLabel="Findings by service"
            onSelect={(key) => navigate(link("/findings", { service: key }))}
          />
        </Card>
        <Card title="Response runs" subtitle="From responses.json" actions={<Link className="btn btn-small" to={link("/response")}>Open Response</Link>}>
          {!runs.available ? (
            <EmptyState title="No responses.json in this workspace" />
          ) : (
            <div className="runs-summary" data-panel="runs">
              {(
                [
                  ["Status", runs.by_status],
                  ["Mode", runs.by_mode],
                  ["Delivery", runs.by_delivery],
                ] as const
              ).map(([title, counts]) => (
                <div key={title} className="runs-group">
                  <h3>{title}</h3>
                  <ul className="count-list">
                    {Object.entries(counts ?? {}).map(([key, value]) => (
                      <li key={key}>
                        <StatusBadge value={key} />
                        <strong>{value}</strong>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </Card>
      </section>

      <Card title="Top attack paths" subtitle="Highest scores first. Click a row to open the path.">
        <DataTable
          id="top-paths"
          label="Top attack paths"
          rows={o.top_paths}
          rowKey={(r) => r.path_id}
          columns={topPathColumns()}
          initialSort={{ column: "rank", dir: "asc" }}
          pageSize={10}
          onRowClick={(row) => navigate(link(`/paths/${encodeURIComponent(row.path_id)}`))}
          emptyText="This scan has no attack paths."
        />
      </Card>

      <Hygiene data={o.hygiene} />

      {(o.warnings.length > 0 || o.problems.length > 0) && (
        <Card title="Warnings and problems" className="card-warn">
          <ul className="plain-list" data-panel="warnings">
            {[...o.problems.map((text) => ["problem", text] as const), ...o.warnings.map((text) => ["warning", text] as const)].map(([kind, text], index) => (
              <li key={`${kind}-${index}`}>
                <Badge tone={kind === "problem" ? "err" : "warn"}>{kind}</Badge> <Text value={text} />
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

export function Overview() {
  const { scan } = useScan();
  const overview = useOverview(scan);
  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={scan ? <>Scan <Text value={scan} mono /> of this account</> : "No scan selected"}
      />
      {!scan ? (
        <EmptyState title="This workspace has no scans">
          Read an account with <code>pathtrace collect</code> and <code>pathtrace scan</code>, or open the demo
          data with <code>python -m pathtrace.web</code>.
        </EmptyState>
      ) : (
        <Async state={overview} what="the overview">
          {(data) => <OverviewBody o={data} />}
        </Async>
      )}
    </>
  );
}
