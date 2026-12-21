import { useMemo } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useAccountGraph, useMergedGraph, usePaths } from "../api/hooks";
import type { PathRow, PathsAnswer } from "../api/types";
import { useScan } from "../app/ScanContext";
import { BandBadge, BoolBadge, MitreChips } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { SelectFilter, Tabs, type TabSpec } from "../components/controls";
import { Async, Card, EmptyState, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { SEVERITY_COLOR } from "../charts/common";
import { ScatterPlot, type ScatterInput } from "../charts/ScatterPlot";
import { GraphView } from "../graph/GraphView";
import type { PathOption } from "../graph/DetailPanel";
import { formatNumber, formatScore, formatTime, SEVERITY_ORDER } from "../lib/format";
import { useQuery } from "../lib/params";
import { PathDetailPage } from "./PathDetail";

const BANDS = SEVERITY_ORDER.filter((band) => band !== "info");
const TABS: TabSpec[] = [
  { id: "merged", label: "Merged graph" },
  { id: "account", label: "Account graph" },
  { id: "list", label: "Ranked list" },
];

export function bandOf(score: number): string {
  return score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}

export function pathOptions(rows: PathRow[]): PathOption[] {
  return rows.map((row) => ({
    id: row.path_id,
    label: `#${row.rank} ${formatScore(row.score)} ${row.route}`,
    score: row.score,
    band: row.band,
  }));
}

function listColumns(link: (to: string, params?: Record<string, string | undefined>) => string): Column<PathRow>[] {
  return [
    { id: "rank", header: "Rank", accessor: (r) => r.rank, kind: "number", align: "right" },
    {
      id: "route",
      header: "Route",
      accessor: (r) => r.route,
      width: "18rem",
      cell: (r) => (
        <Link to={link(`/paths/${encodeURIComponent(r.path_id)}`)} onClick={(event) => event.stopPropagation()}>
          <Text value={r.route} />
        </Link>
      ),
    },
    { id: "score", header: "Score", accessor: (r) => r.score, kind: "number", align: "right", cell: (r) => <strong>{formatScore(r.score)}</strong> },
    { id: "band", header: "Band", accessor: (r) => r.band, kind: "enum", cell: (r) => <BandBadge value={r.band} />, sortValue: (r) => r.score },
    { id: "hops", header: "Hops", accessor: (r) => r.hops, kind: "number", align: "right" },
    {
      id: "conditional",
      header: "Conditional",
      accessor: (r) => r.conditional,
      kind: "enum",
      cell: (r) => <BoolBadge value={r.conditional} yes="conditional" />,
      help: "At least one edge needs a condition to hold.",
    },
    { id: "entry", header: "Entry", accessor: (r) => r.entry, cell: (r) => <Text value={r.entry} mono />, width: "12rem" },
    { id: "entry_kind", header: "Entry kind", accessor: (r) => r.entry_kind ?? "", kind: "enum" },
    { id: "target", header: "Target", accessor: (r) => r.target, cell: (r) => <Text value={r.target} mono />, width: "14rem" },
    { id: "target_kind", header: "Target kind", accessor: (r) => r.target_kind ?? "", kind: "enum" },
    { id: "E", header: "E", accessor: (r) => r.E, kind: "number", align: "right", help: "Exposure of the entry (1.0 internet, 0.7 outside the account, 0.4 assumed breach)." },
    { id: "I", header: "I", accessor: (r) => r.I, kind: "number", align: "right", help: "Impact: data sensitivity times privilege." },
    { id: "A", header: "A", accessor: (r) => r.A, kind: "number", align: "right", help: "Ease: fewer hops and no credential needed score higher." },
    { id: "T", header: "T", accessor: (r) => r.T, kind: "number", align: "right", help: "Threat: OTX pulses on the source address of related activity." },
    { id: "O", header: "O", accessor: (r) => r.O, kind: "number", align: "right", help: "Observed: an edge was used in the last 24 hours by someone outside its baseline." },
    { id: "cheapest_fix", header: "Cheapest fix", accessor: (r) => r.cheapest_fix ?? "", width: "20rem", cell: (r) => <Text value={r.cheapest_fix} mono /> },
    { id: "planted", header: "Lab tags", accessor: (r) => (r.planted ?? []).join(" "), cell: (r) => <Text value={(r.planted ?? []).join(", ")} mono />, help: "The lab's answer-key tags (P1 to P12). Display only; nothing is decided from them." },
    { id: "techniques", header: "ATT&CK", accessor: (r) => (r.techniques ?? []).map((t) => t.id).join(" "), cell: (r) => <MitreChips techniques={r.techniques} />, width: "14rem" },
    { id: "birth_time", header: "Path born", accessor: (r) => r.birth_time ?? "", kind: "date", hidden: true, cell: (r) => <Text value={r.birth_time ? formatTime(r.birth_time) : ""} /> },
    { id: "path_id", header: "Path id", accessor: (r) => r.path_id, hidden: true, cell: (r) => <Text value={r.path_id} mono /> },
  ];
}

function MergedTab({ scan, options }: { scan: string; options: PathOption[] }) {
  const graph = useMergedGraph(scan);
  return (
    <Async state={graph} what="the merged graph">
      {(data) => (
        <Card
          title="Merged attack graph"
          subtitle={`All ${data.paths.length} attack paths on one picture. Red edges are the cheapest cut of some path: removing them closes that path.`}
        >
          <GraphView
            key={`merged|${scan}`}
            id="merged"
            label="Merged attack graph"
            nodes={data.nodes}
            edges={data.edges}
            paths={data.paths.length > 0 ? data.paths.map((p) => ({ id: p.id, label: p.label, score: p.score, band: p.band })) : options}
            dataKey={`merged|${scan}`}
            height={680}
          />
        </Card>
      )}
    </Async>
  );
}

function AccountTab({ scan, options }: { scan: string; options: PathOption[] }) {
  const graph = useAccountGraph(scan);
  return (
    <Async state={graph} what="the account graph">
      {(data) => {
        const big = data.edges.length > 300;
        const hidden = big ? data.edges.filter((edge) => edge.type === "can-become").length : 0;
        return (
          <Card
            title="Account graph"
            subtitle={
              big
                ? `Every resource and relation the scan found. ${formatNumber(hidden)} can-become edges are switched off because the scan has ${formatNumber(data.edges.length)} edges: click the can-become chip to include them. Select a node and focus on it to see its 1 to 3 hop neighbourhood.`
                : "Every resource and relation the scan found. Select a node and focus on it to see its 1 to 3 hop neighbourhood."
            }
          >
            <GraphView
              key={`account|${scan}`}
              id="account"
              label="Account graph"
              nodes={data.nodes}
              edges={data.edges}
              paths={options}
              dataKey={`account|${scan}`}
              initialTypesOff={big ? ["can-become"] : []}
              focusable
              height={720}
            />
          </Card>
        );
      }}
    </Async>
  );
}

function bandBars(by: Record<string, number>): BarDatum[] {
  return BANDS.map((band) => ({
    key: band,
    label: band,
    value: by[band] ?? 0,
    color: SEVERITY_COLOR[band] ?? "var(--chart-1)",
  }));
}

function ListTab({ data }: { data: PathsAnswer }) {
  const { link } = useScan();
  const navigate = useNavigate();
  const query = useQuery();
  const band = query.get("band");
  const entryKind = query.get("entry");
  const conditional = query.get("conditional");
  const rows = useMemo(
    () =>
      data.rows.filter(
        (row) =>
          (band === "" || row.band === band) &&
          (entryKind === "" || row.entry_kind === entryKind) &&
          (conditional === "" || String(row.conditional) === conditional),
      ),
    [data.rows, band, entryKind, conditional],
  );
  const kinds = [...new Set(data.rows.map((row) => row.entry_kind ?? "").filter(Boolean))].sort();
  const histogram: BarDatum[] = data.histogram.map((bin) => ({
    key: String(bin.from),
    label: String(bin.from),
    title: `Score ${bin.from} to ${bin.to}`,
    value: bin.count,
    color: SEVERITY_COLOR[bandOf(bin.from)] ?? "var(--chart-1)",
    lines: [{ label: "Band at the bottom of the bin", value: bandOf(bin.from) }],
  }));
  const points = useMemo<ScatterInput[]>(
    () =>
      data.rows.map((row) => ({
        key: row.path_id,
        x: row.hops,
        y: row.score,
        band: row.band,
        title: `#${row.rank} ${row.route}`,
        lines: [
          { label: "Band", value: row.band },
          { label: "Conditional", value: row.conditional ? "yes" : "no" },
          { label: "Path", value: row.path_id },
        ],
      })),
    [data.rows],
  );
  const open = (id: string) => navigate(link(`/paths/${encodeURIComponent(id)}`));
  return (
    <>
      <section className="grid-3" aria-label="Path charts">
        <Card title="Paths by band" subtitle="Click a bar to filter the list">
          <BarsChart
            data={bandBars(data.by_band)}
            unit="paths"
            ariaLabel="Attack paths by band"
            selected={new Set(band ? [band] : [])}
            onSelect={(key) => query.set({ band: band === key ? null : key })}
          />
        </Card>
        <Card title="Score distribution" subtitle="Paths per 10 points of score">
          <BarsChart data={histogram} unit="paths" ariaLabel="Histogram of attack path scores" />
        </Card>
        <Card title="Score against hops" subtitle="One dot per path. Click a dot to open it.">
          <ScatterPlot inputs={points} ariaLabel="Attack path score against hops" xLabel="Hops" yLabel="Score" onSelect={open} />
        </Card>
      </section>
      <Card title="Ranked attack paths" subtitle="Highest score first. Click a row to open the path.">
        <DataTable
          id="paths"
          label="Attack paths"
          rows={rows}
          rowKey={(row) => row.path_id}
          columns={listColumns(link)}
          initialSort={{ column: "rank", dir: "asc" }}
          pageSize={25}
          onRowClick={(row) => open(row.path_id)}
          exportName="attack-paths"
          emptyText="No attack path matches these filters."
          toolbar={
            <>
              <SelectFilter
                label="Band"
                value={band}
                options={BANDS.map((b) => ({ value: b, count: data.rows.filter((r) => r.band === b).length }))}
                onChange={(value) => query.set({ band: value })}
              />
              <SelectFilter
                label="Entry kind"
                value={entryKind}
                options={kinds.map((kind) => ({ value: kind, count: data.rows.filter((r) => r.entry_kind === kind).length }))}
                onChange={(value) => query.set({ entry: value })}
              />
              <SelectFilter
                label="Conditional"
                value={conditional}
                options={[
                  { value: "true", label: "conditional", count: data.rows.filter((r) => r.conditional).length },
                  { value: "false", label: "unconditional", count: data.rows.filter((r) => !r.conditional).length },
                ]}
                onChange={(value) => query.set({ conditional: value })}
              />
            </>
          }
        />
      </Card>
    </>
  );
}

function PathsBody({ data, scan }: { data: PathsAnswer; scan: string }) {
  const query = useQuery();
  const tab = query.get("tab") || (query.get("band") ? "list" : "merged");
  const options = useMemo(() => pathOptions(data.rows), [data.rows]);
  const top = data.rows[0];
  const conditional = data.rows.filter((row) => row.conditional).length;
  const tabs = TABS.map((item) => (item.id === "list" ? { ...item, count: data.rows.length } : item));
  return (
    <>
      <MetricGrid>
        <Metric id="paths" label="Attack paths" value={formatNumber(data.rows.length)} sub={top ? `top score ${formatScore(top.score)}` : "none"} />
        {BANDS.map((band) => (
          <Metric
            key={band}
            id={`band-${band}`}
            label={`${band[0]?.toUpperCase()}${band.slice(1)} band`}
            value={formatNumber(data.by_band[band] ?? 0)}
            tone={(data.by_band[band] ?? 0) > 0 && band !== "low" ? band : undefined}
            sub={band === "critical" ? "75 and up" : band === "high" ? "50 to 75" : band === "medium" ? "25 to 50" : "under 25"}
          />
        ))}
        <Metric id="conditional" label="Conditional paths" value={formatNumber(conditional)} sub="need a condition to hold" />
      </MetricGrid>
      {data.warnings.length > 0 && (
        <Card title="Warnings" className="card-warn">
          <ul className="plain-list">
            {data.warnings.map((warning) => (
              <li key={warning}>
                <Text value={warning} />
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Tabs tabs={tabs} value={tab} onChange={(id) => query.set({ tab: id }, false)} label="Attack path views" />
      {tab === "merged" && <MergedTab scan={scan} options={options} />}
      {tab === "account" && <AccountTab scan={scan} options={options} />}
      {tab === "list" && <ListTab data={data} />}
    </>
  );
}

export function AttackPaths() {
  const { scan } = useScan();
  const paths = usePaths(scan);
  return (
    <>
      <PageHeader
        title="Attack paths"
        subtitle={scan ? <>Routes an attacker could take in scan <Text value={scan} mono />, from an entry to a target</> : "No scan selected"}
      />
      {!scan ? (
        <EmptyState title="This workspace has no scans" />
      ) : (
        <Async state={paths} what="the attack paths">
          {(data) =>
            data.rows.length === 0 ? (
              <EmptyState title="This scan has no attack paths">
                Nothing in this account links an entry to a sensitive target with the rules PathTrace applies.
              </EmptyState>
            ) : (
              <PathsBody data={data} scan={scan} />
            )
          }
        </Async>
      )}
    </>
  );
}

/** /paths shows the list and graphs; /paths/:pathId shows one path in detail. */
export function PathsRoute() {
  const { pathId } = useParams();
  return pathId ? <PathDetailPage pathId={pathId} /> : <AttackPaths />;
}
