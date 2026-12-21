import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useProvenance } from "../api/hooks";
import type { Provenance as ProvenanceData, ProvenanceRow } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, BoolBadge } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { Async, Card, EmptyState, ErrorNote, Loading, Metric, MetricGrid, PageHeader } from "../components/layout";
import { JsonTree } from "../components/JsonTree";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { seriesColor } from "../charts/common";
import { Timeline, type TimelineItem } from "../charts/Timeline";
import { dash, formatNumber, formatTime, titleCase } from "../lib/format";
import { usePathChoice } from "../lib/usePathChoice";

const CONFIDENCE_COLOR: Record<string, string> = {
  confirmed: "var(--chart-3)",
  inferred: "var(--chart-2)",
  unknown: "var(--sev-info)",
};

export function confidenceColor(name: string, fallbackIndex: number): string {
  return CONFIDENCE_COLOR[name] ?? seriesColor(fallbackIndex + 3);
}

function countBars(counts: Record<string, number>, color: (key: string, index: number) => string): BarDatum[] {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([key, value], index) => ({ key, label: key, value, color: color(key, index) }));
}

function columns(): Column<ProvenanceRow>[] {
  return [
    { id: "index", header: "#", accessor: (r) => r.index + 1, kind: "number", align: "right" },
    { id: "edge", header: "Edge", accessor: (r) => r.edge, width: "18rem", cell: (r) => <Text value={r.edge} mono /> },
    { id: "type", header: "Type", accessor: (r) => r.type, kind: "enum" },
    { id: "key", header: "Key", accessor: (r) => r.key, cell: (r) => <Text value={r.key} mono /> },
    { id: "src", header: "From", accessor: (r) => r.src, hidden: true, cell: (r) => <Text value={r.src} mono /> },
    { id: "dst", header: "To", accessor: (r) => r.dst, hidden: true, cell: (r) => <Text value={r.dst} mono /> },
    { id: "known", header: "In the file", accessor: (r) => r.known, kind: "enum", cell: (r) => <BoolBadge value={r.known} yes="recorded" no="not recorded" />, help: "Whether the provenance file has a record for this edge." },
    {
      id: "confidence",
      header: "Confidence",
      accessor: (r) => r.confidence,
      kind: "enum",
      cell: (r) => <Badge tone={r.confidence === "confirmed" ? "ok" : r.confidence === "inferred" ? "warn" : "muted"}>{r.confidence}</Badge>,
      help: "confirmed: a CloudTrail event shows who made it. inferred: seen in AWS Config or a state file. unknown: no record.",
    },
    { id: "evidence_source", header: "Evidence source", accessor: (r) => r.evidence_source ?? "", kind: "enum", cell: (r) => <Text value={r.evidence_source} /> },
    { id: "validated", header: "Validated", accessor: (r) => r.validated, kind: "enum", cell: (r) => <BoolBadge value={r.validated} yes="validated" no="no" />, help: "The event was checked against the live resource." },
    { id: "event_id", header: "Event id", accessor: (r) => r.event_id ?? "", width: "16rem", cell: (r) => <Text value={r.event_id} mono /> },
    { id: "event_name", header: "Event name", accessor: (r) => r.event_name ?? "", kind: "enum", cell: (r) => <Text value={r.event_name} mono /> },
    { id: "time", header: "Time", accessor: (r) => r.time ?? "", kind: "date", width: "11rem", cell: (r) => <Text value={r.time ? formatTime(r.time) : ""} /> },
    { id: "actor", header: "Actor", accessor: (r) => r.actor ?? "", width: "16rem", cell: (r) => <Text value={r.actor} mono /> },
    { id: "source_ip", header: "Source IP", accessor: (r) => r.source_ip ?? "", cell: (r) => <Text value={r.source_ip} mono /> },
    { id: "user_agent", header: "User agent", accessor: (r) => r.user_agent ?? "", width: "14rem", cell: (r) => <Text value={r.user_agent} /> },
    { id: "origin", header: "Origin", accessor: (r) => r.origin ?? "", kind: "enum", cell: (r) => <Text value={r.origin} />, help: "iac: made by infrastructure code. manual: made by hand." },
    { id: "drift", header: "Drift", accessor: (r) => r.drift, kind: "enum", cell: (r) => <BoolBadge value={r.drift} yes="drift" no="no" />, help: "The edge was made outside the infrastructure code." },
    { id: "reason", header: "Reason", accessor: (r) => r.reason, width: "18rem", cell: (r) => <Text value={r.reason} /> },
  ];
}

function RowDrawer({ row, onClose }: { row: ProvenanceRow | null; onClose: () => void }) {
  return (
    <Drawer open={row !== null} onClose={onClose} wide title={row ? <Text value={`Edge ${row.index + 1}: ${row.edge}`} mono /> : ""} subtitle={row ? row.confidence : undefined}>
      {row && (
        <div className="stack" data-drawer-body="provenance">
          <FieldList>
            <Field label="Edge"><Text value={row.edge} mono /></Field>
            <Field label="Type"><Text value={row.type} /></Field>
            <Field label="Key"><Text value={row.key} mono /></Field>
            <Field label="Recorded in the file">{row.known ? "yes" : "no"}</Field>
            <Field label="Confidence">{row.confidence}</Field>
            <Field label="Evidence source"><Text value={row.evidence_source} /></Field>
            <Field label="Validated">{row.validated ? "yes" : "no"}</Field>
            <Field label="Event id"><Text value={row.event_id} mono /></Field>
            <Field label="Event name"><Text value={row.event_name} mono /></Field>
            <Field label="Time">{formatTime(row.time)}</Field>
            <Field label="Actor"><Text value={row.actor} mono /></Field>
            <Field label="Source IP"><Text value={row.source_ip} mono /></Field>
            <Field label="User agent"><Text value={row.user_agent} /></Field>
            <Field label="Origin"><Text value={row.origin} /></Field>
            <Field label="Drift">{row.drift ? "yes: made outside the infrastructure code" : "no"}</Field>
            <Field label="Reason"><Text value={row.reason} /></Field>
          </FieldList>
        </div>
      )}
    </Drawer>
  );
}

function Body({ data, routeLabel }: { data: ProvenanceData; routeLabel: string }) {
  const { link } = useScan();
  const [open, setOpen] = useState<ProvenanceRow | null>(null);
  const table = useMemo(() => columns(), []);
  const known = data.rows.filter((row) => row.known).length;
  const confidenceNames = Object.keys(data.confidence);
  const items: TimelineItem[] = data.rows.map((row) => ({
    index: row.index,
    label: row.edge,
    time: row.time,
    group: row.confidence,
    color: confidenceColor(row.confidence, confidenceNames.indexOf(row.confidence)),
    flagged: row.drift,
    lines: [
      { label: "Confidence", value: row.confidence },
      { label: "Event", value: row.event_name ?? dash },
      { label: "Actor", value: row.actor ?? dash },
      { label: "Origin", value: row.origin ?? dash },
      { label: "Drift", value: row.drift ? "yes" : "no" },
    ],
  }));
  const groups = confidenceNames.map((name, index) => ({
    id: name,
    label: titleCase(name),
    color: confidenceColor(name, index),
    count: data.confidence[name] ?? 0,
  }));
  return (
    <>
      {!data.available && (
        <Card title="There is no provenance file for this scan" className="card-warn">
          <p data-provenance="missing">
            <Text value={data.reason ?? "No provenance file."} /> Without it the edges below cannot be traced to the change that created them, so each one is marked
            unknown. Run <code>pathtrace provenance</code> to build it.
          </p>
        </Card>
      )}
      <MetricGrid>
        <Metric id="born" label="Path born" value={data.birth_time ? formatTime(data.birth_time).slice(0, 10) : dash} sub={data.birth_time ? formatTime(data.birth_time).slice(11) : "no dated edge"} hint="When the newest edge of the path was created: the moment the path became possible." />
        <Metric id="completing" label="Completing edge" value={<Text value={data.completing_edge} mono />} text hint="The edge created last, which completed the path." />
        <Metric id="drift" label="Drift" value={data.drift ? "yes" : "no"} tone={data.drift ? "warn" : "ok"} sub={data.drift ? "an edge was made by hand" : "all edges came from code"} text />
        <Metric id="known" label="Edges recorded" value={`${known} of ${data.rows.length}`} sub="in the provenance file" />
        <Metric id="validated" label="Validated" value={formatNumber(data.validated)} sub="checked against the live resource" />
      </MetricGrid>
      {data.path_completing_event && (
        <Card title="Event that completed the path" subtitle="From the correlation of the path with the event log">
          <JsonTree value={data.path_completing_event} defaultDepth={2} />
        </Card>
      )}
      <Card title="When each edge was created" subtitle="One lane per edge of the path, in path order. A diamond marks drift. Click a marker for every field.">
        <Timeline items={items} groups={groups} ariaLabel="Creation time of each edge, coloured by confidence" onSelect={(index) => setOpen(data.rows[index] ?? null)} selected={open?.index ?? null} />
      </Card>
      <section className="grid-3" aria-label="Provenance breakdowns">
        <Card title="Confidence" subtitle="How sure the file is who made each edge">
          <BarsChart data={countBars(data.confidence, confidenceColor)} unit="edges" ariaLabel="Edges by confidence" />
        </Card>
        <Card title="Origin" subtitle="Made by infrastructure code, by hand, or unknown">
          <BarsChart data={countBars(data.origins, (_k, i) => seriesColor(i))} unit="edges" ariaLabel="Edges by origin" />
        </Card>
        <Card title="Evidence source" subtitle="Where the record comes from">
          <BarsChart data={countBars(data.evidence_sources, (_k, i) => seriesColor(i + 4))} unit="edges" ariaLabel="Edges by evidence source" />
        </Card>
      </section>
      <Card title="Provenance of every edge" subtitle={<>Every field the file holds, for each edge of <Text value={routeLabel} mono /></>}>
        <DataTable
          id="provenance"
          label="Edge provenance"
          rows={data.rows}
          rowKey={(row) => String(row.index)}
          columns={table}
          pageSize={25}
          onRowClick={setOpen}
          exportName={`${data.path_id}-provenance`}
          emptyText="This path has no edges."
        />
        <div className="button-row">
          <Link className="btn" to={link(`/paths/${encodeURIComponent(data.path_id)}`)}>Open the path</Link>
          <Link className="btn" to={link("/verification", { path: data.path_id })}>Verification</Link>
        </div>
      </Card>
      <RowDrawer row={open} onClose={() => setOpen(null)} />
    </>
  );
}

export function Provenance() {
  const choice = usePathChoice();
  const data = useProvenance(choice.scan, choice.pathId);
  return (
    <>
      <PageHeader
        title="Provenance"
        subtitle={
          choice.row ? (
            <>Who or what created each edge of <Text value={choice.row.route} mono /> (rank {choice.row.rank}, score {choice.row.score})</>
          ) : (
            "Who or what created each edge of a path"
          )
        }
      />
      {!choice.scan ? (
        <EmptyState title="This workspace has no scans" />
      ) : choice.error ? (
        <ErrorNote error={choice.error} />
      ) : choice.loading ? (
        <Loading what="the paths" />
      ) : !choice.pathId ? (
        <EmptyState title="This scan has no attack paths">Provenance is shown for one attack path at a time.</EmptyState>
      ) : (
        <Async state={data} what="the provenance">
          {(answer) => <Body data={answer} routeLabel={choice.row?.route ?? answer.path_id} />}
        </Async>
      )}
    </>
  );
}
