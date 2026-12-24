import { useMemo, useState } from "react";
import { useLocation, useNavigate, useParams } from "react-router";
import { useMitre, useMitreSources } from "../api/hooks";
import type { MitreAnswer, MitreMappingRow, MitreTechniqueRow } from "../api/types";
import { useScan } from "../app/ScanContext";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { Heatmap, type HeatCell } from "../charts/Heatmap";
import { Badge, MitreChip } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { SearchBox, SelectFilter, Tabs } from "../components/controls";
import { Field, FieldList } from "../components/Drawer";
import { Async, Card, EmptyState, ErrorNote, Loading, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { CoverageChart } from "../mitre/CoverageChart";
import { cellCount, filtersActive, Matrix, matches, type MatrixFilters } from "../mitre/Matrix";
import { SOURCE_LABEL, SOURCE_META, SourceMarkers } from "../mitre/sources";
import { TechniqueDrawer } from "../mitre/TechniqueDrawer";
import { dash, formatNumber, formatTime } from "../lib/format";
import { useQuery } from "../lib/params";

const TABS = [
  { id: "matrix", label: "Matrix" },
  { id: "coverage", label: "Coverage" },
  { id: "gaps", label: "Gaps" },
  { id: "techniques", label: "All techniques" },
  { id: "sources", label: "Sources and assumptions" },
];

const SOURCE_COLOR: Record<string, string> = {
  rules: "var(--chart-1)",
  response: "var(--chart-2)",
  planted: "var(--chart-5)",
  checks: "var(--chart-3)",
  graph: "var(--chart-7)",
  runs: "var(--chart-6)",
  alerts: "var(--chart-4)",
};

const GAP_KINDS: { id: keyof MitreAnswer["gaps"]; label: string; help: string }[] = [
  { id: "no_source", label: "No evidence at all", help: "IaaS techniques with none of the seven kinds of evidence. These are the gaps the matrix shows." },
  { id: "no_detection_rule", label: "No detection rule", help: "Techniques no rule in rules/detections names." },
  { id: "no_posture_check", label: "No posture check", help: "Techniques no posture check maps to." },
  { id: "not_referenced", label: "Not referenced", help: "Techniques no rule, planted path, posture check or graph rule refers to." },
];

function techniqueColumns(): Column<MitreTechniqueRow>[] {
  return [
    { id: "id", header: "ID", accessor: (t) => t.id, cell: (t) => <MitreChip technique={{ id: t.id, name: t.name, tactics: t.tactics }} /> },
    { id: "name", header: "Name", accessor: (t) => t.name, width: "16rem", cell: (t) => <Text value={t.name} /> },
    { id: "tactics", header: "Tactics", accessor: (t) => t.tactics.join(", "), width: "14rem", cell: (t) => <Text value={t.tactics.join(", ")} /> },
    { id: "parent", header: "Parent", accessor: (t) => t.parent ?? "", cell: (t) => <Text value={t.parent} mono /> },
    { id: "in_iaas", header: "IaaS", accessor: (t) => t.in_iaas, kind: "enum", cell: (t) => (t.in_iaas ? <Badge tone="ok">IaaS</Badge> : <Badge tone="muted">parent only</Badge>) },
    {
      id: "covered",
      header: "Evidence",
      accessor: (t) => (t.covered ? (t.assumption_only ? "assumption only" : "covered") : "gap"),
      kind: "enum",
      cell: (t) => (t.covered ? t.assumption_only ? <Badge tone="warn">assumption only</Badge> : <Badge tone="ok">covered</Badge> : <Badge tone="muted">gap</Badge>),
    },
    { id: "sources", header: "Kinds of evidence", accessor: (t) => t.sources.join(", "), width: "10rem", cell: (t) => <SourceMarkers sources={t.sources} /> },
    ...SOURCE_META.map<Column<MitreTechniqueRow>>((s) => ({
      id: `n_${s.id}`,
      header: s.label,
      accessor: (t) => t.counts[s.id] ?? 0,
      kind: "number",
      align: "right",
      hidden: true,
      help: s.help,
    })),
    { id: "scan_paths", header: "Attack paths in the scan", accessor: (t) => t.counts.scan_paths ?? 0, kind: "number", align: "right", hidden: true },
    { id: "platforms", header: "Platforms", accessor: (t) => t.platforms.join(", "), hidden: true, cell: (t) => <Text value={t.platforms.join(", ")} /> },
    { id: "url", header: "URL (text only)", accessor: (t) => t.url, hidden: true, cell: (t) => <Text value={t.url} mono /> },
    { id: "description", header: "Description", accessor: (t) => t.description, hidden: true, width: "24rem", cell: (t) => <Text value={t.description} /> },
  ];
}

function mappingColumns(): Column<MitreMappingRow>[] {
  return [
    { id: "source", header: "Table", accessor: (r) => r.source, kind: "enum", cell: (r) => <Text value={r.source} /> },
    { id: "id", header: "Row", accessor: (r) => r.id, cell: (r) => <strong>{r.id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "18rem", cell: (r) => <Text value={r.title} /> },
    { id: "technique", header: "Technique", accessor: (r) => r.technique, kind: "enum", cell: (r) => <MitreChip technique={{ id: r.technique, name: r.technique_name }} /> },
    { id: "technique_name", header: "Technique name", accessor: (r) => r.technique_name, cell: (r) => <Text value={r.technique_name} /> },
    { id: "evidence_kind", header: "Source", accessor: (r) => r.evidence_kind, kind: "enum", cell: (r) => <Text value={r.evidence_kind} />, help: "rule or script: this project says so. attack-text: MITRE's own description says so. judgement: an assumption." },
    {
      id: "assumption",
      header: "Assumption",
      accessor: (r) => r.assumption,
      kind: "enum",
      cell: (r) => (r.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">sourced</Badge>),
    },
    { id: "basis", header: "Basis", accessor: (r) => r.basis, width: "26rem", cell: (r) => <Text value={r.basis} /> },
    { id: "reason", header: "Reason (assumptions)", accessor: (r) => r.reason ?? "", width: "22rem", cell: (r) => <Text value={r.reason} /> },
    { id: "file", header: "File", accessor: (r) => r.file, hidden: true, cell: (r) => <Text value={r.file} mono /> },
    { id: "kind", header: "Table name", accessor: (r) => r.table, hidden: true, kind: "enum", cell: (r) => <Text value={r.table} /> },
  ];
}

function gapColumns(): Column<MitreTechniqueRow>[] {
  return [
    { id: "id", header: "ID", accessor: (t) => t.id, cell: (t) => <Text value={t.id} mono /> },
    { id: "name", header: "Name", accessor: (t) => t.name, width: "18rem", cell: (t) => <Text value={t.name} /> },
    { id: "tactics", header: "Tactics", accessor: (t) => t.tactics.join(", "), width: "16rem", cell: (t) => <Text value={t.tactics.join(", ")} /> },
    { id: "parent", header: "Parent", accessor: (t) => t.parent ?? "", cell: (t) => <Text value={t.parent} mono /> },
    { id: "iaas", header: "IaaS", accessor: (t) => (t.in_iaas ? "yes" : "no"), kind: "enum" },
    { id: "sources", header: "Evidence it does have", accessor: (t) => t.sources.join(", "), cell: (t) => <SourceMarkers sources={t.sources} /> },
    { id: "url", header: "URL (text only)", accessor: (t) => t.url, hidden: true, cell: (t) => <Text value={t.url} mono /> },
    { id: "description", header: "Description", accessor: (t) => t.description, hidden: true, width: "24rem", cell: (t) => <Text value={t.description} /> },
  ];
}

function filtersFrom(query: ReturnType<typeof useQuery>): MatrixFilters {
  return { q: query.get("q"), source: query.get("source"), cover: query.get("cover"), assume: query.get("assume"), tactic: query.get("tactic") };
}

function SourcesTab() {
  const sources = useMitreSources();
  return (
    <Async state={sources} what="the mapping lines">
      {(data) => {
        const fromRules = data.rows.filter((row) => row.table === "detections").length;
        return (
        <>
          <Card title="Dataset" subtitle="The ATT&CK subset this page reads. It is committed in the repository and never fetched while you use the interface.">
            <FieldList>
              <Field label="Name"><Text value={data.source.name} /></Field>
              <Field label="Version"><span data-field="version">{data.source.version}</span></Field>
              <Field label="STIX spec">{data.source.spec_version}</Field>
              <Field label="Modified">{formatTime(data.source.modified)}</Field>
              <Field label="Source URL (text only)"><Text value={data.source.url} mono /></Field>
              <Field label="sha256 of the download"><Text value={data.source.sha256} mono /></Field>
              <Field label="Built"><span>{formatTime(data.source.generated_at)}</span></Field>
              <Field label="Dataset file"><Text value={data.files.dataset} mono /></Field>
              <Field label="Mapping tables"><Text value={data.files.tables.join(", ")} mono /></Field>
              <Field label="Detection rules"><Text value={data.files.detections} mono /></Field>
              <Field label="Lines in the table below"><span data-field="rows">{data.counts.rows}</span> ({data.counts.sourced} sourced, <span data-field="assumptions">{data.counts.assumptions}</span> assumptions)</Field>
              <Field label="Where the lines come from"><span data-field="from-files">{data.rows.length - fromRules}</span> technique entries in the mapping files, <span data-field="from-rules">{fromRules}</span> from the detection rules</Field>
            </FieldList>
            <p className="mx-copyright" data-field="copyright">
              <Text value={data.source.copyright} />
            </p>
          </Card>
          <Card title={`Every mapping line (${data.rows.length})`} subtitle="Each line says which technique it maps to, where the claim comes from, and, for an assumption, why it is one. A line that is not an assumption is stated by this project's own rule or script, or by MITRE's description of the technique.">
            <DataTable id="mapping-rows" label="Mapping lines" rows={data.rows} columns={mappingColumns()} rowKey={(r, i) => `${r.source}-${r.id}-${r.technique}-${i}`} pageSize={25} exportName="attack-mapping-rows" initialSort={{ column: "source", dir: "asc" }} />
          </Card>
          <Card title={`Checks and paths with no technique (${data.no_technique.length})`} subtitle="These have no honest technique, so none is forced on them.">
            <DataTable
              id="no-technique"
              label="Rows with no technique"
              rows={data.no_technique}
              rowKey={(r) => `${r.table}-${r.id}`}
              columns={[
                { id: "table", header: "Table", accessor: (r) => r.table, kind: "enum" },
                { id: "id", header: "Row", accessor: (r) => r.id, cell: (r) => <strong>{r.id}</strong> },
                { id: "title", header: "Title", accessor: (r) => r.title, width: "18rem", cell: (r) => <Text value={r.title} /> },
                { id: "reason", header: "Reason", accessor: (r) => r.reason, width: "40rem", cell: (r) => <Text value={r.reason} /> },
              ]}
              pageSize={10}
              exportName="attack-no-technique"
            />
          </Card>
        </>
        );
      }}
    </Async>
  );
}

function CoverageTab({ data, onFilter }: { data: MitreAnswer; onFilter: (updates: Record<string, string | null>) => void }) {
  const active = data.tactics.filter((t) => !t.empty);
  // a kind of evidence with no technique has no bar (a bar of length zero shows nothing); the row of chips above lists all seven
  const bySource: BarDatum[] = SOURCE_META.map((s) => ({
    key: s.id,
    label: s.label,
    value: data.totals.by_source[s.id] ?? 0,
    color: SOURCE_COLOR[s.id] ?? "var(--chart-8)",
    lines: [{ label: "What counts", value: s.help }],
  })).filter((item) => item.value > 0);
  const cells: HeatCell[] = [];
  const tacticNames = new Map(data.tactics.map((t) => [t.shortname, t.name]));
  for (const column of data.matrix) {
    for (const entry of column.techniques) {
      for (const id of [entry.id, ...entry.children]) {
        const t = data.techniques.find((x) => x.id === id);
        if (!t?.in_iaas) continue;
        for (const source of t.sources) {
          const row = tacticNames.get(column.tactic) ?? column.tactic;
          const column_ = SOURCE_LABEL[source] ?? source;
          const found = cells.find((c) => c.row === row && c.column === column_);
          if (found) found.value += 1;
          else cells.push({ row, column: column_, value: 1 });
        }
      }
    }
  }
  const sourceByLabel = new Map(SOURCE_META.map((s) => [s.label, s.id]));
  const tacticByName = new Map(data.tactics.map((t) => [t.name, t.shortname]));
  return (
    <>
      <section className="grid-2" aria-label="Coverage charts">
        <Card title="Techniques with and without evidence, by tactic" subtitle="A technique that fits several tactics counts in each. Click a bar to open the tactic in the matrix.">
          <CoverageChart tactics={data.tactics} onSelect={(shortname) => onFilter({ tab: null, tactic: shortname })} />
        </Card>
        <Card title="Techniques by kind of evidence" subtitle="A technique with two kinds counts in both.">
          <BarsChart orientation="rows" data={bySource} unit="techniques" ariaLabel="Techniques by kind of evidence" onSelect={(key) => onFilter({ tab: null, source: key })} />
        </Card>
      </section>
      <Card title="Tactic by kind of evidence" subtitle="How many IaaS techniques of each tactic have each kind of evidence. Click a cell to see them in the matrix.">
        <Heatmap
          rows={active.map((t) => t.name)}
          columns={SOURCE_META.map((s) => s.label)}
          cells={cells}
          unit="techniques"
          ariaLabel="IaaS techniques by tactic and kind of evidence"
          onSelect={(row, column) => onFilter({ tab: null, tactic: tacticByName.get(row) ?? null, source: sourceByLabel.get(column) ?? null })}
        />
      </Card>
      <Card title="Coverage of each tactic" subtitle="Covered means at least one of the seven kinds of evidence.">
        <div className="table-scroll">
          <table className="table stat-table" data-list="tactic-coverage" aria-label="Coverage of each tactic">
            <thead>
              <tr>
                <th scope="col">Tactic</th>
                <th scope="col">ID</th>
                <th scope="col" className="num">Techniques</th>
                <th scope="col" className="num">Sub-techniques</th>
                <th scope="col" className="num">IaaS</th>
                <th scope="col" className="num">Covered</th>
                <th scope="col" className="num">Share</th>
                <th scope="col">Bar</th>
              </tr>
            </thead>
            <tbody>
              {data.tactics.map((t) => (
                <tr key={t.id} data-tactic-row={t.shortname} data-empty={t.empty ? "true" : "false"}>
                  <th scope="row"><Text value={t.name} /></th>
                  <td><Text value={t.id} mono /></td>
                  <td className="num">{t.techniques}</td>
                  <td className="num">{t.sub_techniques}</td>
                  <td className="num">{t.iaas}</td>
                  <td className="num">{t.covered}</td>
                  <td className="num">{t.empty ? dash : `${t.percent}%`}</td>
                  <td>
                    {t.empty ? (
                      <span className="muted">no IaaS technique</span>
                    ) : (
                      <span className="mx-bar mx-bar-wide" role="img" aria-label={`${t.percent} percent covered`} data-percent={t.percent}>
                        <span className="mx-bar-fill" style={{ width: `${t.percent}%` }} />
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}

function GapsTab({ data }: { data: MitreAnswer }) {
  const query = useQuery();
  const sources = useMitreSources();
  const kind = (query.get("gap", "no_source") as keyof MitreAnswer["gaps"]) || "no_source";
  const spec = GAP_KINDS.find((item) => item.id === kind) ?? GAP_KINDS[0]!;
  const byId = useMemo(() => new Map(data.techniques.map((t) => [t.id, t])), [data.techniques]);
  const rows = useMemo(() => (data.gaps[spec.id] ?? []).map((id) => byId.get(id)).filter((t): t is MitreTechniqueRow => t !== undefined), [data.gaps, spec.id, byId]);
  const reasons = new Map((sources.data?.no_technique ?? []).map((r) => [r.id, r.reason]));
  return (
    <>
      <MetricGrid>
        {GAP_KINDS.map((item) => (
          <Metric key={item.id} id={`gap-${item.id}`} label={item.label} value={formatNumber(data.gaps[item.id].length)} hint={item.help} sub={kind === item.id ? "shown below" : "click to show"} to={`?${new URLSearchParams({ ...Object.fromEntries(query.params), tab: "gaps", gap: item.id }).toString()}`} />
        ))}
        <Metric id="gap-checks" label="Checks with no technique" value={formatNumber(data.gaps.checks_without_technique.length)} sub="see Sources and assumptions" />
        <Metric id="gap-planted" label="Planted paths with no technique" value={formatNumber(data.gaps.planted_without_technique.length)} />
      </MetricGrid>
      <Card title={`${spec.label} (${rows.length})`} subtitle={spec.help} id="gaps-card">
        <DataTable id="gaps" label={spec.label} rows={rows} columns={gapColumns()} rowKey={(t) => t.id} pageSize={25} exportName={`attack-gaps-${spec.id}`} initialSort={{ column: "id", dir: "asc" }} emptyText="No gap of this kind." />
      </Card>
      {data.gaps.checks_without_technique.length > 0 && (
        <Card title="Posture checks with no technique" subtitle="No technique fits these honestly, so none is forced. The reason is recorded.">
          <ul className="plain-list" data-list="checks-without-technique">
            {data.gaps.checks_without_technique.map((id) => (
              <li key={id}>
                <strong>{id}</strong>: <Text value={reasons.get(id)} empty={sources.loading ? "loading the reason..." : "no reason recorded"} />
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

function MitreBody({ data, techniqueId }: { data: MitreAnswer; techniqueId: string | null }) {
  const query = useQuery();
  const navigate = useNavigate();
  const location = useLocation();
  const tab = query.get("tab", "matrix");
  const filters = filtersFrom(query);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [expandAll, setExpandAll] = useState(false);
  const active = filtersActive(filters);
  const total = cellCount(data);
  const byId = useMemo(() => new Map(data.techniques.map((t) => [t.id, t])), [data.techniques]);
  const inMatrix = useMemo(() => {
    const ids = new Set<string>();
    for (const column of data.matrix) {
      if (filters.tactic && column.tactic !== filters.tactic) continue;
      for (const entry of column.techniques) {
        ids.add(entry.id);
        for (const child of entry.children) ids.add(child);
      }
    }
    return ids;
  }, [data.matrix, filters.tactic]);
  const matching = useMemo(() => [...inMatrix].filter((id) => {
    const t = byId.get(id);
    return t !== undefined && t.in_iaas && matches(t, filters);
  }).length, [inMatrix, byId, filters]);
  const openTechnique = (id: string) => navigate({ pathname: `/mitre/${encodeURIComponent(id)}`, search: location.search });
  const closeTechnique = () => navigate({ pathname: "/mitre", search: location.search });
  const gaps = data.gaps.no_source.length;
  const covered = data.totals.covered;
  const filterBar = (
    <div className="filter-bar mx-filters" data-filters="matrix">
      <SearchBox value={filters.q} onChange={(value) => query.set({ q: value })} label="Search techniques" placeholder="Search id, name or tactic" />
      <SelectFilter
        label="Evidence"
        value={filters.source}
        onChange={(value) => query.set({ source: value })}
        options={[...SOURCE_META.map((s) => ({ value: s.id, label: s.label, count: data.totals.by_source[s.id] ?? 0 })), { value: "none", label: "none (a gap)", count: gaps }]}
        allLabel="Any"
      />
      <SelectFilter
        label="Coverage"
        value={filters.cover}
        onChange={(value) => query.set({ cover: value })}
        options={[
          { value: "covered", label: "covered", count: covered },
          { value: "gap", label: "gap", count: gaps },
        ]}
      />
      <SelectFilter
        label="Mapping"
        value={filters.assume}
        onChange={(value) => query.set({ assume: value })}
        options={[
          { value: "sourced", label: "has a sourced mapping" },
          { value: "assumption", label: "assumption only", count: data.totals.assumption_only },
        ]}
      />
      <SelectFilter label="Tactic" value={filters.tactic} onChange={(value) => query.set({ tactic: value })} options={data.tactics.filter((t) => !t.empty).map((t) => ({ value: t.shortname, label: t.name, count: t.iaas }))} />
      <button type="button" className="btn btn-small" onClick={() => setExpandAll(!expandAll)} aria-pressed={expandAll} data-action="expand-all">
        {expandAll ? "Collapse all" : "Expand all sub-techniques"}
      </button>
      {active && (
        <button type="button" className="btn btn-small" onClick={() => query.set({ q: null, source: null, cover: null, assume: null, tactic: null })} data-action="clear-filters">
          Clear filters
        </button>
      )}
    </div>
  );
  return (
    <>
      <MetricGrid>
        <Metric id="iaas" label="IaaS techniques" value={formatNumber(data.totals.iaas)} sub={`${data.totals.top_level} techniques, ${data.totals.sub_techniques} sub-techniques`} />
        <Metric id="covered" label="With evidence" value={formatNumber(covered)} sub={`${((covered / Math.max(1, data.totals.iaas)) * 100).toFixed(1)}% of IaaS techniques`} tone={covered > 0 ? "ok" : undefined} />
        <Metric id="gaps" label="Gaps" value={formatNumber(gaps)} sub="IaaS techniques with no evidence" tone={gaps > 0 ? "warn" : "ok"} to={`?${new URLSearchParams({ ...Object.fromEntries(query.params), tab: "gaps" }).toString()}`} />
        <Metric id="assumption-only" label="Assumption only" value={formatNumber(data.totals.assumption_only)} sub="every mapping to them is a judgement call" />
        <Metric id="tactics" label="Tactics with techniques" value={formatNumber(data.tactics.filter((t) => !t.empty).length)} sub={`of ${data.tactics.length}; ${data.empty_tactics.length} have no IaaS technique`} />
        <Metric id="rows" label="Items in the mapping files" value={formatNumber(data.totals.mapping_rows)} sub={`${data.totals.mapping_entries} technique entries, ${data.totals.assumption_entries} of them assumptions`} />
        <Metric id="rules" label="Detection rules" value={formatNumber(data.totals.detection_rules)} />
        <Metric id="version" label="ATT&CK version" value={data.source.version} text sub={data.source.name} />
      </MetricGrid>
      <ul className="mx-sources" aria-label="Kinds of evidence" data-list="source-counts">
        {SOURCE_META.map((s) => (
          <li key={s.id} data-source-count={s.id}>
            <button type="button" className="mx-source-btn" onClick={() => query.set({ tab: null, source: filters.source === s.id ? null : s.id })} aria-pressed={filters.source === s.id} title={s.help}>
              <span className="mx-mark" data-source={s.id} aria-hidden="true">
                {s.letter}
              </span>
              <span>{s.label}</span>
              <strong>{data.totals.by_source[s.id] ?? 0}</strong>
            </button>
          </li>
        ))}
      </ul>
      <Tabs
        label="MITRE ATT&CK views"
        value={tab}
        onChange={(id) => query.set({ tab: id === "matrix" ? null : id, gap: null }, false)}
        tabs={TABS.map((item) => ({ ...item, count: item.id === "gaps" ? gaps : item.id === "techniques" ? data.techniques.length : undefined }))}
      />
      {tab === "matrix" && (
        <Card
          title="Matrix"
          subtitle={
            <>
              One column for each of the {data.tactics.filter((t) => !t.empty).length} tactics that have IaaS techniques. A filled cell has evidence; the letters say which kind. Click a cell for its rules, paths, checks, runs and alerts.{" "}
              <span data-readout="matrix">
                {active ? `${formatNumber(matching)} of ${formatNumber(data.totals.iaas)} IaaS techniques match.` : `${formatNumber(total)} cells for ${formatNumber(data.totals.iaas)} IaaS techniques (a technique in several tactics has a cell in each).`}
              </span>
            </>
          }
          id="matrix-card"
        >
          {filterBar}
          <ul className="mx-legend" aria-label="Cell colours" data-list="matrix-legend">
            <li><span className="mx-swatch" data-state="covered" aria-hidden="true" /> evidence from this project</li>
            <li><span className="mx-swatch" data-state="assumption" aria-hidden="true" /> assumption only</li>
            <li><span className="mx-swatch" data-state="gap" aria-hidden="true" /> gap: no evidence</li>
            <li><span className="mx-swatch" data-state="parent" aria-hidden="true" /> parent shown for its sub-techniques</li>
            {SOURCE_META.map((s) => (
              <li key={s.id} title={s.help}>
                <span className="mx-mark" data-source={s.id} aria-hidden="true">{s.letter}</span> {s.label}
              </li>
            ))}
          </ul>
          <Matrix
            data={data}
            filters={filters}
            expanded={expanded}
            expandAll={expandAll}
            onToggle={(id) =>
              setExpanded((previous) => {
                const next = new Set(previous);
                if (next.has(id)) next.delete(id);
                else next.add(id);
                return next;
              })
            }
            selected={techniqueId}
            onOpen={openTechnique}
          />
        </Card>
      )}
      {tab === "coverage" && <CoverageTab data={data} onFilter={(updates) => query.set(updates, false)} />}
      {tab === "gaps" && <GapsTab data={data} />}
      {tab === "techniques" && (
        <Card title={`All techniques (${data.techniques.length})`} subtitle="The 104 IaaS techniques and the 3 parents that are kept because a sub-technique of theirs is IaaS." id="techniques-card">
          <DataTable
            id="techniques"
            label="All techniques"
            rows={data.techniques}
            columns={techniqueColumns()}
            rowKey={(t) => t.id}
            selectedKey={techniqueId}
            onRowClick={(row) => openTechnique(row.id)}
            initialSort={{ column: "id", dir: "asc" }}
            pageSize={25}
            exportName="attack-techniques"
          />
        </Card>
      )}
      {tab === "sources" && <SourcesTab />}
      <TechniqueDrawer id={techniqueId} onClose={closeTechnique} />
    </>
  );
}

/** /mitre and /mitre/:techniqueId: the same page, the second with a technique open in the side panel. */
export function Mitre() {
  const { scan } = useScan();
  const { techniqueId } = useParams();
  const state = useMitre(scan);
  return (
    <>
      <PageHeader
        title="MITRE ATT&CK"
        subtitle={
          <>
            ATT&amp;CK Enterprise techniques for IaaS, and the evidence this project has for each. Coverage is for scan <Text value={scan} mono empty="none" />.
          </>
        }
      />
      {state.error && !state.data ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : !state.data ? (
        <Loading what="the ATT&CK matrix" />
      ) : state.data.techniques.length === 0 ? (
        <EmptyState title="No ATT&CK data">The dataset in rules/mitre is empty.</EmptyState>
      ) : (
        <MitreBody data={state.data} techniqueId={techniqueId ?? null} />
      )}
    </>
  );
}

