import { useMemo } from "react";
import { useFindings } from "../api/hooks";
import type { CatalogueRow, FindingRow, Findings as FindingsData, Technique } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, MitreChips, SeverityBadge, StatusBadge } from "../components/Badge";
import { Code } from "../components/Code";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { JsonTree } from "../components/JsonTree";
import { Async, Card, EmptyState, Metric, MetricGrid, PageHeader } from "../components/layout";
import { SearchBox, SelectFilter, Tabs, ToggleChips } from "../components/controls";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { SEVERITY_COLOR } from "../charts/common";
import { Heatmap } from "../charts/Heatmap";
import { formatBytes, formatNumber, formatTime, severityRank, SEVERITY_ORDER, titleCase } from "../lib/format";
import { toggleInList, useQuery } from "../lib/params";

const SEVERITIES = SEVERITY_ORDER.filter((s) => s !== "info");

function tally<T>(items: T[], key: (item: T) => string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(key(item), (counts.get(key(item)) ?? 0) + 1);
  return counts;
}

function topEntries(counts: Map<string, number>, limit: number): [string, number][] {
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit);
}

function findingColumns(): Column<FindingRow>[] {
  return [
    { id: "id", header: "#", accessor: (r) => r.id, kind: "number", align: "right", width: "3rem" },
    { id: "check_id", header: "Check", accessor: (r) => r.check_id, kind: "enum", cell: (r) => <strong>{r.check_id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "16rem", cell: (r) => <Text value={r.title} /> },
    { id: "severity", header: "Severity", accessor: (r) => r.severity, kind: "enum", cell: (r) => <SeverityBadge value={r.severity} />, sortValue: (r) => severityRank(r.severity) },
    { id: "service", header: "Service", accessor: (r) => r.service, kind: "enum" },
    { id: "cis_area", header: "CIS area", accessor: (r) => r.cis_area, kind: "enum" },
    { id: "cis_ref", header: "CIS ref", accessor: (r) => r.cis_ref, cell: (r) => <Text value={r.cis_ref} /> },
    { id: "level", header: "Level", accessor: (r) => r.level, kind: "enum", cell: (r) => <StatusBadge value={r.level} /> },
    { id: "resource", header: "Resource", accessor: (r) => r.resource, width: "16rem", cell: (r) => <Text value={r.resource} mono /> },
    { id: "fix_hint", header: "Fix hint", accessor: (r) => r.fix_hint, width: "18rem", cell: (r) => <Text value={r.fix_hint} /> },
    { id: "status", header: "Status", accessor: (r) => r.status, kind: "enum", cell: (r) => <StatusBadge value={r.status} /> },
    { id: "created_at", header: "Created", accessor: (r) => r.created_at, kind: "date", cell: (r) => <Text value={formatTime(r.created_at)} /> },
    { id: "updated_at", header: "Updated", accessor: (r) => r.updated_at, kind: "date", hidden: true, cell: (r) => <Text value={formatTime(r.updated_at)} /> },
    {
      id: "techniques",
      header: "MITRE ATT&CK",
      accessor: (r) => r.techniques.map((t) => t.id).join(" "),
      cell: (r) => <MitreChips techniques={r.techniques} />,
      width: "11rem",
      help: "Techniques this check maps to. A dashed chip with ? is an assumption.",
    },
    { id: "evidence_bytes", header: "Evidence size", accessor: (r) => r.evidence_bytes, kind: "number", align: "right", hidden: true, cell: (r) => formatBytes(r.evidence_bytes) },
    { id: "evidence_truncated", header: "Evidence cut", accessor: (r) => r.evidence_truncated, kind: "enum", hidden: true, cell: (r) => (r.evidence_truncated ? <Badge tone="warn">cut at 20 KB</Badge> : "no") },
    { id: "note", header: "Check note", accessor: (r) => r.note, hidden: true, width: "20rem", cell: (r) => <Text value={r.note} /> },
    {
      id: "evidence",
      header: "Evidence",
      accessor: (r) => (r.evidence === null ? (r.evidence_preview ?? "") : JSON.stringify(r.evidence)),
      hidden: true,
      width: "20rem",
      cell: (r) => <Text value={r.evidence === null ? (r.evidence_preview ?? "") : JSON.stringify(r.evidence)} mono />,
    },
  ];
}

function catalogueColumns(): Column<CatalogueRow>[] {
  return [
    { id: "check_id", header: "Check", accessor: (r) => r.check_id, cell: (r) => <strong>{r.check_id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "16rem", cell: (r) => <Text value={r.title} /> },
    { id: "state", header: "Result", accessor: (r) => r.state, kind: "enum", cell: (r) => <StatusBadge value={r.state} /> },
    { id: "findings", header: "Findings", accessor: (r) => r.findings, kind: "number", align: "right" },
    { id: "severity", header: "Severity", accessor: (r) => r.severity, kind: "enum", cell: (r) => <SeverityBadge value={r.severity} />, sortValue: (r) => severityRank(r.severity) },
    { id: "service", header: "Service", accessor: (r) => r.service, kind: "enum" },
    { id: "cis_area", header: "CIS area", accessor: (r) => r.cis_area, kind: "enum" },
    { id: "cis_ref", header: "CIS ref", accessor: (r) => r.cis_ref, cell: (r) => <Text value={r.cis_ref} /> },
    { id: "level", header: "Level", accessor: (r) => r.level, kind: "enum", cell: (r) => <StatusBadge value={r.level} /> },
    { id: "skipped_reason", header: "Skipped because", accessor: (r) => r.skipped_reason ?? "", width: "16rem", cell: (r) => <Text value={r.skipped_reason} /> },
    { id: "fix_hint", header: "Fix hint", accessor: (r) => r.fix_hint, width: "18rem", cell: (r) => <Text value={r.fix_hint} /> },
    {
      id: "techniques",
      header: "MITRE ATT&CK",
      accessor: (r) => r.techniques.map((t) => t.id).join(" "),
      cell: (r) => (r.techniques.length === 0 ? <span className="text-empty">none (no honest technique)</span> : <MitreChips techniques={r.techniques} />),
      width: "11rem",
    },
    { id: "note", header: "Check note", accessor: (r) => r.note, hidden: true, width: "20rem", cell: (r) => <Text value={r.note} /> },
    { id: "result", header: "Result text", accessor: (r) => r.result, hidden: true, cell: (r) => <Text value={r.result} /> },
  ];
}

function TechniqueTable({ techniques }: { techniques: Technique[] }) {
  if (techniques.length === 0) return <p className="muted">No technique is mapped to this check.</p>;
  return (
    <ul className="technique-list">
      {techniques.map((t) => (
        <li key={t.id}>
          <div className="technique-head">
            <MitreChips techniques={[t]} />
            <Text value={t.name} />
            {t.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{t.source}</Badge>}
          </div>
          <p className="muted">
            Tactics: <Text value={t.tactics.join(", ")} />
          </p>
          <p>
            <strong>Basis:</strong> <Text value={t.basis} />
          </p>
          {t.assumption && t.reason && (
            <p>
              <strong>Why it is an assumption:</strong> <Text value={t.reason} />
            </p>
          )}
        </li>
      ))}
    </ul>
  );
}

function FindingDrawer({ row, onClose }: { row: FindingRow | null; onClose: () => void }) {
  return (
    <Drawer
      open={row !== null}
      onClose={onClose}
      wide
      title={row ? <><Text value={row.check_id} /> {"\u00b7"} <Text value={row.title} /></> : ""}
      subtitle={row ? <Text value={row.resource} mono /> : undefined}
    >
      {row && (
        <div className="stack" data-drawer-body="finding">
          <div className="badge-row">
            <SeverityBadge value={row.severity} />
            <StatusBadge value={row.status} />
            <StatusBadge value={row.level} />
          </div>
          <FieldList>
            <Field label="Check">{row.check_id}</Field>
            <Field label="Severity">{row.severity}</Field>
            <Field label="Status">{row.status}</Field>
            <Field label="Service"><Text value={row.service} /></Field>
            <Field label="CIS area"><Text value={row.cis_area} /></Field>
            <Field label="CIS reference"><Text value={row.cis_ref} /></Field>
            <Field label="Level">{row.level}</Field>
            <Field label="Resource"><Text value={row.resource} mono /></Field>
            <Field label="Created">{formatTime(row.created_at)}</Field>
            <Field label="Updated">{formatTime(row.updated_at)}</Field>
            <Field label="Evidence size">{formatBytes(row.evidence_bytes)}</Field>
          </FieldList>
          <section>
            <h3>How to fix it</h3>
            <p><Text value={row.fix_hint} /></p>
          </section>
          <section>
            <h3>About this check</h3>
            <p><Text value={row.note} /></p>
          </section>
          <section>
            <h3>MITRE ATT&amp;CK</h3>
            <TechniqueTable techniques={row.techniques} />
          </section>
          <section>
            <h3>Evidence</h3>
            {row.evidence !== null ? (
              <JsonTree value={row.evidence} defaultDepth={2} />
            ) : (
              <>
                <p className="muted">
                  The evidence is {formatBytes(row.evidence_bytes)}, over the 20 KB the page loads. The start of it:
                </p>
                <Code text={row.evidence_preview ?? ""} />
              </>
            )}
          </section>
          <section>
            <h3>Every field of the row</h3>
            <JsonTree value={row} defaultDepth={0} />
          </section>
        </div>
      )}
    </Drawer>
  );
}

function CheckDrawer({ row, findings, onClose, onOpenFinding }: { row: CatalogueRow | null; findings: FindingRow[]; onClose: () => void; onOpenFinding: (id: number) => void }) {
  const mine = row ? findings.filter((f) => f.check_id === row.check_id) : [];
  return (
    <Drawer
      open={row !== null}
      onClose={onClose}
      wide
      title={row ? <><Text value={row.check_id} /> {"\u00b7"} <Text value={row.title} /></> : ""}
      subtitle={row ? `${row.service} \u00b7 ${row.cis_area}` : undefined}
    >
      {row && (
        <div className="stack" data-drawer-body="check">
          <div className="badge-row">
            <StatusBadge value={row.state} />
            <SeverityBadge value={row.severity} />
            <StatusBadge value={row.level} />
          </div>
          <FieldList>
            <Field label="Result"><Text value={row.result} /></Field>
            <Field label="Findings in this scan">{row.findings}</Field>
            <Field label="CIS reference"><Text value={row.cis_ref} /></Field>
            {row.skipped_reason && <Field label="Skipped because"><Text value={row.skipped_reason} /></Field>}
          </FieldList>
          <section>
            <h3>How to fix it</h3>
            <p><Text value={row.fix_hint} /></p>
          </section>
          <section>
            <h3>About this check</h3>
            <p><Text value={row.note} /></p>
          </section>
          <section>
            <h3>MITRE ATT&amp;CK</h3>
            <TechniqueTable techniques={row.techniques} />
          </section>
          <section>
            <h3>Findings from this check ({mine.length})</h3>
            {mine.length === 0 ? (
              <p className="muted">{row.state === "skipped" ? "The check did not run, so it found nothing and passed nothing." : "The check passed: it found nothing."}</p>
            ) : (
              <ul className="plain-list">
                {mine.map((f) => (
                  <li key={f.id}>
                    <button type="button" className="link-button" onClick={() => onOpenFinding(f.id)}>
                      <Text value={f.resource} mono />
                    </button>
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

function FindingsBody({ data }: { data: FindingsData }) {
  const query = useQuery();
  const tab = query.get("tab", "findings");
  const severityText = query.get("severity");
  const severities = query.list("severity");
  const service = query.get("service");
  const area = query.get("area");
  const level = query.get("level");
  const tech = query.get("tech");
  const text = query.get("q");
  const state = query.get("state");
  const openId = query.get("open");
  const openCheck = query.get("check");

  const rows = data.rows;
  const filtered = useMemo(() => {
    const needle = text.trim().toLowerCase();
    const wanted = severityText ? severityText.split(",") : [];
    return rows.filter((row) => {
      if (wanted.length > 0 && !wanted.includes(row.severity)) return false;
      if (service && row.service !== service) return false;
      if (area && row.cis_area !== area) return false;
      if (level && row.level !== level) return false;
      if (tech && !row.techniques.some((t) => t.id === tech)) return false;
      if (needle === "") return true;
      const haystack = [row.check_id, row.title, row.resource, row.fix_hint, row.service, row.cis_area, row.cis_ref, ...row.techniques.map((t) => `${t.id} ${t.name}`)]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [rows, severityText, service, area, level, tech, text]);

  const bySeverity = tally(rows, (r) => r.severity);
  const byService = tally(rows, (r) => r.service);
  const byArea = tally(rows, (r) => r.cis_area);
  const byTechnique = useMemo(() => {
    const counts = new Map<string, { id: string; name: string; count: number; sourced: boolean }>();
    for (const row of rows) {
      for (const t of row.techniques) {
        const entry = counts.get(t.id) ?? { id: t.id, name: t.name, count: 0, sourced: false };
        entry.count += 1;
        entry.sourced = entry.sourced || !t.assumption;
        counts.set(t.id, entry);
      }
    }
    return [...counts.values()].sort((a, b) => b.count - a.count || a.id.localeCompare(b.id)).slice(0, 12);
  }, [rows]);

  const serviceNames = [...byService.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name]) => name);
  const heatCells = rows.reduce<{ row: string; column: string; value: number }[]>((cells, row) => {
    const found = cells.find((c) => c.row === row.service && c.column === row.severity);
    if (found) found.value += 1;
    else cells.push({ row: row.service, column: row.severity, value: 1 });
    return cells;
  }, []);

  const severityData: BarDatum[] = SEVERITIES.filter((s) => bySeverity.has(s)).map((s) => ({
    key: s,
    label: s,
    value: bySeverity.get(s) ?? 0,
    color: SEVERITY_COLOR[s] ?? "var(--sev-info)",
  }));
  const areaData: BarDatum[] = topEntries(byArea, 12).map(([key, value]) => ({ key, label: key, value, color: "var(--chart-1)" }));
  const serviceData: BarDatum[] = topEntries(byService, 12).map(([key, value]) => ({ key, label: key, value, color: "var(--chart-6)" }));
  const techniqueData: BarDatum[] = byTechnique.map((t) => ({
    key: t.id,
    label: `${t.id} ${t.name}`,
    value: t.count,
    color: t.sourced ? "var(--chart-4)" : "var(--chart-2)",
    lines: [{ label: "Mapping", value: t.sourced ? "sourced" : "assumption only" }],
  }));

  const finding = openId === "" ? null : (rows.find((r) => String(r.id) === openId) ?? null);
  const check = openCheck === "" ? null : (data.catalogue.find((c) => c.check_id === openCheck) ?? null);
  const filterCount = severities.length + [service, area, level, tech, text].filter(Boolean).length;
  const counts = {
    pass: data.catalogue.filter((c) => c.state === "pass").length,
    finding: data.catalogue.filter((c) => c.state === "finding").length,
    skipped: data.catalogue.filter((c) => c.state === "skipped").length,
  };
  const catalogue = state ? data.catalogue.filter((c) => c.state === state) : data.catalogue;
  const distinctResources = new Set(rows.map((r) => r.resource)).size;

  return (
    <>
      <Tabs
        label="Findings views"
        value={tab}
        onChange={(id) => query.set({ tab: id === "findings" ? null : id, open: null, check: null }, false)}
        tabs={[
          { id: "findings", label: "Findings", count: rows.length },
          { id: "catalogue", label: "Catalogue of checks", count: data.catalogue.length },
        ]}
      />

      {tab === "findings" ? (
        <>
          <MetricGrid>
            <Metric id="total" label="Findings" value={formatNumber(rows.length)} sub={`${formatNumber(distinctResources)} resources`} />
            {SEVERITIES.map((s) => (
              <Metric key={s} id={s} label={titleCase(s)} value={formatNumber(bySeverity.get(s) ?? 0)} tone={s} />
            ))}
            <Metric id="services" label="Services" value={formatNumber(byService.size)} />
            <Metric id="areas" label="CIS areas" value={formatNumber(byArea.size)} />
            <Metric id="checks" label="Checks run" value={`${data.checks_run} of ${data.checks_total}`} sub={`${data.skipped.length} skipped`} />
          </MetricGrid>

          <section className="grid-3" aria-label="Charts">
            <Card title="By severity" subtitle="Click a bar to filter">
              <BarsChart data={severityData} unit="findings" ariaLabel="Findings by severity" selected={new Set(severities)} onSelect={(key) => query.set({ severity: toggleInList(severities, key) })} />
            </Card>
            <Card title="By CIS area" subtitle="Click a bar to filter">
              <BarsChart orientation="rows" data={areaData} unit="findings" ariaLabel="Findings by CIS area" selected={new Set(area ? [area] : [])} onSelect={(key) => query.set({ area: area === key ? null : key })} />
            </Card>
            <Card title="By service" subtitle="Click a bar to filter">
              <BarsChart orientation="rows" data={serviceData} unit="findings" ariaLabel="Findings by service" selected={new Set(service ? [service] : [])} onSelect={(key) => query.set({ service: service === key ? null : key })} />
            </Card>
          </section>
          <section className="grid-2" aria-label="More charts">
            <Card title="Service by severity" subtitle="Each cell counts findings. Click one to filter on both.">
              <Heatmap
                rows={serviceNames}
                columns={[...SEVERITIES]}
                cells={heatCells}
                unit="findings"
                ariaLabel="Findings by service and severity"
                columnColors={SEVERITY_COLOR}
                onSelect={(row, column) => query.set({ service: row, severity: column })}
              />
            </Card>
            <Card title="MITRE ATT&CK techniques" subtitle="Most common techniques across findings. Click a bar to filter.">
              {techniqueData.length === 0 ? (
                <EmptyState title="No technique is mapped to these findings" />
              ) : (
                <>
                  <ul className="legend" aria-label="Legend">
                    <li><span className="legend-btn"><span className="swatch" style={{ background: "var(--chart-4)" }} />sourced mapping</span></li>
                    <li><span className="legend-btn"><span className="swatch" style={{ background: "var(--chart-2)" }} />assumption only</span></li>
                  </ul>
                  <BarsChart orientation="rows" data={techniqueData} unit="findings" ariaLabel="Findings by ATT&CK technique" selected={new Set(tech ? [tech] : [])} onSelect={(key) => query.set({ tech: tech === key ? null : key })} />
                </>
              )}
            </Card>
          </section>

          <Card title="All findings" subtitle={`${formatNumber(filtered.length)} of ${formatNumber(rows.length)} shown. Click a row for the evidence.`}>
            <div className="filter-bar" role="search" aria-label="Findings filters">
              <ToggleChips
                label="Severity"
                selected={new Set(severities)}
                onToggle={(value) => query.set({ severity: toggleInList(severities, value) })}
                options={SEVERITIES.map((s) => ({ value: s, count: bySeverity.get(s) ?? 0, color: SEVERITY_COLOR[s] }))}
              />
              <SelectFilter label="Service" value={service} onChange={(v) => query.set({ service: v })} options={serviceNames.map((s) => ({ value: s, count: byService.get(s) }))} />
              <SelectFilter label="CIS area" value={area} onChange={(v) => query.set({ area: v })} options={[...byArea.keys()].sort().map((s) => ({ value: s, count: byArea.get(s) }))} />
              <SelectFilter label="Level" value={level} onChange={(v) => query.set({ level: v })} options={[...tally(rows, (r) => r.level).entries()].map(([value, count]) => ({ value, count }))} />
              {tech && <Badge tone="note">technique {tech}</Badge>}
              <SearchBox label="Search findings" value={text} onChange={(v) => query.set({ q: v })} placeholder="Check, title, resource, technique" />
              {filterCount > 0 && (
                <button type="button" className="btn btn-small" onClick={() => query.set({ severity: null, service: null, area: null, level: null, tech: null, q: null })}>
                  Clear {filterCount} filter{filterCount === 1 ? "" : "s"}
                </button>
              )}
            </div>
            <DataTable
              id="findings"
              label="Findings"
              rows={filtered}
              columns={findingColumns()}
              rowKey={(r) => String(r.id)}
              selectedKey={finding ? String(finding.id) : null}
              onRowClick={(row) => query.set({ open: String(row.id) }, false)}
              initialSort={{ column: "severity", dir: "asc" }}
              pageSize={25}
              emptyText="No finding matches these filters."
            />
          </Card>
        </>
      ) : (
        <>
          <MetricGrid>
            <Metric id="pass" label="Passed" value={counts.pass} tone="ok" sub="ran and found nothing" />
            <Metric id="finding" label="With findings" value={counts.finding} tone={counts.finding > 0 ? "high" : "ok"} />
            <Metric id="skipped" label="Skipped" value={counts.skipped} sub="could not run on this snapshot" />
            <Metric id="catalogue" label="Checks in the catalogue" value={data.catalogue.length} />
          </MetricGrid>
          <Card title="Catalogue of checks" subtitle="Every posture check, whether it passed, found something or was skipped, and why.">
            <div className="filter-bar">
              <ToggleChips
                label="Result"
                selected={new Set(state ? [state] : [])}
                onToggle={(value) => query.set({ state: state === value ? null : value })}
                options={(["pass", "finding", "skipped"] as const).map((s) => ({ value: s, count: counts[s] }))}
              />
            </div>
            <DataTable
              id="catalogue"
              label="Catalogue of checks"
              rows={catalogue}
              columns={catalogueColumns()}
              rowKey={(r) => r.check_id}
              selectedKey={check?.check_id ?? null}
              onRowClick={(row) => query.set({ check: row.check_id }, false)}
              initialSort={{ column: "check_id", dir: "asc" }}
              pageSize={50}
            />
          </Card>
        </>
      )}

      <FindingDrawer row={finding} onClose={() => query.set({ open: null }, false)} />
      <CheckDrawer
        row={check}
        findings={rows}
        onClose={() => query.set({ check: null }, false)}
        onOpenFinding={(id) => query.set({ check: null, open: String(id), tab: null }, false)}
      />
    </>
  );
}

export function Findings() {
  const { scan } = useScan();
  const findings = useFindings(scan);
  return (
    <>
      <PageHeader
        title="Findings"
        subtitle={scan ? <>Posture checks on scan <Text value={scan} mono /></> : "No scan selected"}
      />
      {!scan ? (
        <EmptyState title="This workspace has no scans" />
      ) : (
        <Async state={findings} what="the findings">
          {(data) => <FindingsBody data={data} />}
        </Async>
      )}
    </>
  );
}
