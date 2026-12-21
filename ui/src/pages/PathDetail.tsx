import { useMemo, useState } from "react";
import { Link } from "react-router";
import { usePathDetail } from "../api/hooks";
import type { PathDetail, PathEdgeRow } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, BandBadge, BoolBadge, MitreChip, MitreChips } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { Code } from "../components/Code";
import { Tabs, type TabSpec } from "../components/controls";
import { Async, Card, EmptyState, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { SEVERITY_COLOR, seriesColor } from "../charts/common";
import { WaterfallChart, type WaterfallStep } from "../charts/WaterfallChart";
import { AttrTable, EvidenceBlock } from "../graph/DetailPanel";
import { GraphView } from "../graph/GraphView";
import { asText, dash, formatNumber, formatScore, formatTime } from "../lib/format";
import { useQuery } from "../lib/params";

const TABS: TabSpec[] = [
  { id: "chain", label: "Chain" },
  { id: "score", label: "Score" },
  { id: "edges", label: "Edges" },
  { id: "fix", label: "Fix and ATT&CK" },
];

const FACTOR_NAMES: Record<string, string> = {
  E: "E exposure",
  I: "I impact",
  A: "A ease",
  T: "T threat",
  O: "O observed",
};

/** Steps of the score arithmetic as floating bars on a 0 to 100 scale. */
export function waterfallSteps(detail: Pick<PathDetail, "score_steps" | "factors">, color: string): WaterfallStep[] {
  const steps = detail.score_steps;
  const points = steps.map((step, index) => (index === steps.length - 1 ? step.running : step.running * 100));
  const out: WaterfallStep[] = [];
  steps.forEach((step, index) => {
    const to = points[index] ?? 0;
    const from = index === 0 ? 0 : (points[index - 1] ?? 0);
    const last = index === steps.length - 1;
    const first = index === 0;
    const change = to - from;
    out.push({
      key: `step-${index}`,
      label: first ? "E" : last ? "cap" : ["", "× I", "× A", "× boost"][index] ?? step.label,
      title: step.label,
      text: first ? to.toFixed(1) : `${change >= 0 ? "+" : "\u2212"}${Math.abs(change).toFixed(1)}`,
      from,
      to,
      color: first ? "var(--chart-1)" : change < 0 ? "var(--chart-5)" : change > 0 ? "var(--chart-3)" : "var(--chart-grid)",
      lines: [{ label: last ? "Score" : "Factor", value: last ? formatScore(step.value) : String(step.value) }],
    });
  });
  out.push({
    key: "score",
    label: "Score",
    title: "Final score",
    text: formatScore(detail.score_steps.at(-1)?.running ?? 0),
    from: 0,
    to: detail.score_steps.at(-1)?.running ?? 0,
    color,
    lines: [],
  });
  return out;
}

function attrKeys(edges: PathEdgeRow[]): string[] {
  const keys = new Set<string>();
  for (const edge of edges) for (const key of Object.keys(edge.attrs)) if (key !== "fix" && key !== "fix_cost") keys.add(key);
  return [...keys].sort();
}

function edgeColumns(edges: PathEdgeRow[]): Column<PathEdgeRow>[] {
  return [
    { id: "index", header: "#", accessor: (e) => e.index + 1, kind: "number", align: "right" },
    { id: "src", header: "From", accessor: (e) => e.src, width: "12rem", cell: (e) => <Text value={e.src} mono /> },
    { id: "dst", header: "To", accessor: (e) => e.dst, width: "12rem", cell: (e) => <Text value={e.dst} mono /> },
    { id: "type", header: "Type", accessor: (e) => e.type, kind: "enum" },
    { id: "key", header: "Key", accessor: (e) => e.key, cell: (e) => <Text value={e.key} mono /> },
    { id: "conditional", header: "Conditional", accessor: (e) => e.conditional, kind: "enum", cell: (e) => <BoolBadge value={e.conditional} yes="conditional" /> },
    { id: "in_cheapest_cut", header: "Cheapest cut", accessor: (e) => e.in_cheapest_cut, kind: "enum", cell: (e) => (e.in_cheapest_cut ? <Badge tone="critical">cut here</Badge> : <span className="text-empty">{dash}</span>) },
    { id: "fix", header: "Fix", accessor: (e) => e.fix, kind: "enum", cell: (e) => <Text value={e.fix} mono /> },
    { id: "fix_cost", header: "Fix cost", accessor: (e) => e.fix_cost, kind: "number", align: "right" },
    ...attrKeys(edges).map<Column<PathEdgeRow>>((key) => ({
      id: `attr:${key}`,
      header: key,
      accessor: (e) => asText(e.attrs[key]),
      cell: (e) => <Text value={e.attrs[key]} mono />,
      help: `Edge attribute ${key}`,
    })),
    { id: "techniques", header: "ATT&CK", accessor: (e) => e.techniques.map((t) => t.id).join(" "), width: "12rem", cell: (e) => <MitreChips techniques={e.techniques} /> },
    { id: "planted", header: "Lab tag", accessor: (e) => e.planted_tags.join(" "), cell: (e) => <Text value={e.planted_tags.join(", ")} mono />, help: "The lab's answer-key tag. Display only." },
    { id: "provenance", header: "Provenance", accessor: (e) => (e.provenance ? JSON.stringify(e.provenance) : ""), hidden: true },
    { id: "evidence", header: "Evidence", accessor: (e) => (e.evidence_truncated ? "(too large)" : JSON.stringify(e.evidence ?? null)), hidden: true, width: "20rem" },
  ];
}

function EdgeDrawer({ edge, onClose }: { edge: PathEdgeRow | null; onClose: () => void }) {
  return (
    <Drawer open={edge !== null} onClose={onClose} wide title={edge ? <Text value={`Edge ${edge.index + 1}: ${edge.label}`} mono /> : ""} subtitle={edge ? `${edge.src} \u2192 ${edge.dst}` : undefined}>
      {edge && (
        <div className="stack" data-drawer-body="path-edge">
          <FieldList>
            <Field label="From"><Text value={edge.src} mono /></Field>
            <Field label="To"><Text value={edge.dst} mono /></Field>
            <Field label="Type"><Text value={edge.type} /></Field>
            <Field label="Key"><Text value={edge.key} mono /></Field>
            <Field label="Conditional">{edge.conditional ? "yes" : "no"}</Field>
            <Field label="In the cheapest cut">{edge.in_cheapest_cut ? "yes" : "no"}</Field>
            <Field label="Fix"><Text value={edge.fix} mono /></Field>
            <Field label="Fix cost">{edge.fix_cost ?? dash}</Field>
            <Field label="Lab tag (read-only)"><Text value={edge.planted_tags.join(", ")} mono /></Field>
          </FieldList>
          <section>
            <h3>Attributes</h3>
            <AttrTable attrs={edge.attrs} label="Edge attributes" />
          </section>
          <section>
            <h3>Evidence</h3>
            <EvidenceBlock evidence={edge.evidence} truncated={edge.evidence_truncated} preview={edge.evidence_preview} bytes={edge.evidence_bytes} />
          </section>
          {edge.provenance && (
            <section>
              <h3>Provenance</h3>
              <AttrTable attrs={edge.provenance} label="Edge provenance" />
            </section>
          )}
          <section>
            <h3>ATT&amp;CK techniques</h3>
            <MitreChips techniques={edge.techniques} empty="None mapped." />
          </section>
        </div>
      )}
    </Drawer>
  );
}

function ChainTab({ detail }: { detail: PathDetail }) {
  const chain = detail.chain;
  if (!chain) return <EmptyState title="No graph for this path" />;
  return (
    <Card title="The chain" subtitle="Left to right from the entry to the target. Red edges are the cheapest cut.">
      <GraphView
        key={`chain|${detail.scan}|${detail.path_id}`}
        id="chain"
        label={`Chain of ${detail.route}`}
        nodes={chain.nodes}
        edges={chain.edges}
        paths={[{ id: detail.path_id, label: detail.route, score: detail.score, band: detail.band }]}
        dataKey={`chain|${detail.scan}|${detail.path_id}`}
        height={440}
        compact
      />
    </Card>
  );
}

function ScoreTab({ detail }: { detail: PathDetail }) {
  const bars: BarDatum[] = detail.breakdown.map((item, index) => ({
    key: item.factor.split(" ")[0] ?? item.factor,
    label: item.factor,
    value: item.value,
    color: seriesColor(index),
    lines: [{ label: "Meaning", value: item.meaning }],
  }));
  const steps = waterfallSteps(detail, SEVERITY_COLOR[detail.band] ?? "var(--chart-1)");
  return (
    <>
      <MetricGrid>
        <Metric id="score" label="Score" value={formatScore(detail.score)} tone={detail.band as "critical" | "high" | "medium" | "low"} sub={`${detail.band} band`} />
        {(["E", "I", "A", "T", "O"] as const).map((factor) => (
          <Metric key={factor} id={`factor-${factor}`} label={FACTOR_NAMES[factor] ?? factor} value={String(detail.factors[factor])} />
        ))}
      </MetricGrid>
      <section className="grid-2" aria-label="Score charts">
        <Card title="The five factors" subtitle="Each factor is between 0 and 1. Hover a bar for what it measures.">
          <BarsChart orientation="rows" domain={[0, 1]} data={bars} unit="value" ariaLabel="Score factors" />
        </Card>
        <Card title="How the score is reached" subtitle="Start at the exposure, multiply by each factor, cap at 1 and multiply by 100.">
          <WaterfallChart steps={steps} ariaLabel="Score waterfall" />
        </Card>
      </section>
      <Card title="The formula" subtitle="E × I × A × (1 + 0.25 T + 0.5 O), capped at 1, times 100">
        <Code text={detail.formula} label="Copy" />
      </Card>
      <Card title="What each factor means">
        <DataTable
          id="factors"
          label="Score factors"
          rows={detail.breakdown}
          rowKey={(row) => row.factor}
          pageSize={10}
          columns={[
            { id: "factor", header: "Factor", accessor: (r) => r.factor },
            { id: "value", header: "Value", accessor: (r) => r.value, kind: "number", align: "right" },
            { id: "meaning", header: "Meaning", accessor: (r) => r.meaning, width: "32rem", cell: (r) => <Text value={r.meaning} /> },
          ]}
        />
      </Card>
    </>
  );
}

function EdgesTab({ detail }: { detail: PathDetail }) {
  const [open, setOpen] = useState<PathEdgeRow | null>(null);
  const columns = useMemo(() => edgeColumns(detail.edges), [detail.edges]);
  return (
    <>
      <Card title="Edges of the path" subtitle="Every attribute of every edge. Click a row for its evidence and provenance.">
        <DataTable
          id="path-edges"
          label="Path edges"
          rows={detail.edges}
          rowKey={(row) => String(row.index)}
          columns={columns}
          pageSize={25}
          onRowClick={setOpen}
          exportName={`${detail.path_id}-edges`}
        />
      </Card>
      <EdgeDrawer edge={open} onClose={() => setOpen(null)} />
    </>
  );
}

function FixTab({ detail }: { detail: PathDetail }) {
  const { link } = useScan();
  const cut = detail.edges.filter((edge) => edge.in_cheapest_cut);
  return (
    <>
      <Card title="Cheapest fix" subtitle="Cutting these edges closes this path. The fix names the change that removes each one.">
        {cut.length === 0 ? (
          <EmptyState title="No cut was found for this path" />
        ) : (
          <DataTable
            id="cheapest-fix"
            label="Cheapest fix"
            rows={cut}
            rowKey={(row) => String(row.index)}
            pageSize={10}
            columns={[
              { id: "edge", header: "Edge", accessor: (r) => r.label, width: "16rem", cell: (r) => <Text value={`${r.src} \u2192 ${r.dst}: ${r.label}`} mono /> },
              { id: "fix", header: "Fix", accessor: (r) => r.fix, cell: (r) => <Text value={r.fix} mono /> },
              { id: "fix_cost", header: "Cost", accessor: (r) => r.fix_cost, kind: "number", align: "right" },
              { id: "techniques", header: "ATT&CK", accessor: (r) => r.techniques.map((t) => t.id).join(" "), cell: (r) => <MitreChips techniques={r.techniques} /> },
            ]}
          />
        )}
        <div className="button-row">
          <Link className="btn" to={link("/verification", { path: detail.path_id })}>Verify a fix for this path</Link>
        </div>
      </Card>
      <Card title="ATT&CK techniques on this path" subtitle="A dashed chip with a ? is an assumption: a judgement call, with its reason shown.">
        {detail.techniques.length === 0 ? (
          <EmptyState title="No technique is mapped to this path" />
        ) : (
          <ul className="technique-list" data-list="path-techniques">
            {detail.techniques.map((technique) => (
              <li key={technique.id}>
                <div className="technique-head">
                  <MitreChip technique={technique} />
                  <Text value={technique.name} />
                  {technique.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{technique.source}</Badge>}
                  <span className="muted">{technique.tactics.join(", ")}</span>
                </div>
                <p>
                  <Text value={technique.assumption && technique.reason ? `${technique.reason} (${technique.basis})` : technique.basis} />
                </p>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Lab answer-key tags" subtitle="Read-only labels from the practice lab. Nothing in the analysis uses them.">
        <Text value={detail.planted.join(", ")} mono empty="This path carries no lab tag." />
      </Card>
    </>
  );
}

function DetailBody({ detail }: { detail: PathDetail }) {
  const { link } = useScan();
  const query = useQuery();
  const tab = query.get("tab") || "chain";
  return (
    <>
      <PageHeader
        title="Attack path"
        subtitle={<><BandBadge value={detail.band} /> <strong>{formatScore(detail.score)}</strong> <Text value={detail.route} mono /></>}
        actions={
          <>
            <Link className="btn" to={link("/paths")}>All paths</Link>
            <Link className="btn" to={link("/provenance", { path: detail.path_id })} data-action="provenance">Provenance</Link>
            <Link className="btn btn-primary" to={link("/verification", { path: detail.path_id })} data-action="verification">Verification</Link>
          </>
        }
      />
      <MetricGrid>
        <Metric id="score" label="Score" value={formatScore(detail.score)} tone={detail.band as "critical" | "high" | "medium" | "low"} sub={`${detail.band} band`} />
        <Metric id="hops" label="Hops" value={formatNumber(detail.hops)} />
        <Metric id="conditional" label="Conditional" value={detail.conditional ? "yes" : "no"} text />
        <Metric id="entry" label="Entry" value={<Text value={detail.entry_label} mono />} sub={detail.entry_type} text />
        <Metric id="target" label="Target" value={<Text value={detail.target_label} mono />} sub={detail.target_type} text />
        <Metric id="born" label="Path born" value={detail.birth_time ? formatTime(detail.birth_time).slice(0, 10) : dash} sub={detail.birth_time ? formatTime(detail.birth_time).slice(11) : "no provenance"} />
        <Metric id="techniques" label="ATT&CK techniques" value={formatNumber(detail.techniques.length)} sub={`${detail.techniques.filter((t) => t.assumption).length} assumptions`} />
      </MetricGrid>
      {detail.completing_event && (
        <Card title="Event that completed the path">
          <AttrTable attrs={detail.completing_event} label="Completing event" />
        </Card>
      )}
      <Tabs tabs={TABS} value={tab} onChange={(id) => query.set({ tab: id }, false)} label="Path views" />
      {tab === "chain" && <ChainTab detail={detail} />}
      {tab === "score" && <ScoreTab detail={detail} />}
      {tab === "edges" && <EdgesTab detail={detail} />}
      {tab === "fix" && <FixTab detail={detail} />}
    </>
  );
}

export function PathDetailPage({ pathId }: { pathId: string }) {
  const { scan } = useScan();
  const detail = usePathDetail(scan, pathId);
  return (
    <Async state={detail} what="the path">
      {(data) => <DetailBody detail={data} />}
    </Async>
  );
}
