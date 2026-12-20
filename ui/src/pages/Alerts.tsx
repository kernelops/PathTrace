import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useAlerts } from "../api/hooks";
import type { AlertRow, Alerts as AlertsData, RescoredPath } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, BandBadge, BoolBadge, MitreChips, SeverityBadge, StatusBadge } from "../components/Badge";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { JsonTree } from "../components/JsonTree";
import { Async, Card, EmptyState, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { CompareBars } from "../charts/CompareBars";
import { SEVERITY_COLOR, seriesColor } from "../charts/common";
import { SwimLane } from "../charts/SwimLane";
import { useQuery } from "../lib/params";
import { formatNumber, formatScore, formatTime, severityRank, SEVERITY_ORDER, titleCase } from "../lib/format";

function bandOf(score: number): string {
  return score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}

function tally<T>(items: T[], key: (item: T) => string): [string, number][] {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(key(item), (counts.get(key(item)) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

function alertColumns(): Column<AlertRow>[] {
  return [
    { id: "time", header: "Time", accessor: (r) => r.time, kind: "date", width: "11rem", cell: (r) => <Text value={formatTime(r.time)} /> },
    { id: "rule_id", header: "Rule", accessor: (r) => r.rule_id, kind: "enum", cell: (r) => <strong>{r.rule_id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "16rem", cell: (r) => <Text value={r.title} /> },
    { id: "severity", header: "Severity", accessor: (r) => r.severity, kind: "enum", cell: (r) => <SeverityBadge value={r.severity} />, sortValue: (r) => severityRank(r.severity) },
    {
      id: "was",
      header: "Original severity",
      accessor: (r) => r.was,
      kind: "enum",
      cell: (r) => (r.was === r.severity ? <SeverityBadge value={r.was} /> : <span className="raised"><SeverityBadge value={r.was} /> {"\u2192"} <SeverityBadge value={r.severity} /></span>),
      help: "What the rule said before correlation with the attack paths raised it.",
    },
    { id: "technique", header: "Technique", accessor: (r) => r.technique ?? "", kind: "enum", cell: (r) => <MitreChips techniques={r.techniques.filter((t) => t.id === r.technique)} /> },
    { id: "also", header: "Also", accessor: (r) => r.also.map((t) => t.id).join(" "), cell: (r) => <MitreChips techniques={r.also} />, help: "More techniques the same rule maps to." },
    { id: "tactic", header: "Tactic", accessor: (r) => r.tactic ?? "", kind: "enum", cell: (r) => <Text value={r.tactic} /> },
    { id: "actor", header: "Actor", accessor: (r) => r.actor, width: "16rem", cell: (r) => <Text value={r.actor} mono /> },
    { id: "relations", header: "Path relations", accessor: (r) => r.relations.length, kind: "number", align: "right", cell: (r) => <Text value={r.relations.length === 0 ? "none" : `${r.relations.length}: ${r.relations.slice(0, 2).join(", ")}${r.relations.length > 2 ? ", \u2026" : ""}`} />, exportValue: (r) => r.relations.join("; ") },
    { id: "path_completing", header: "Completing", accessor: (r) => r.path_completing, kind: "enum", cell: (r) => <BoolBadge value={r.path_completing} yes="completes a path" />, help: "The event completes the last missing step of an attack path." },
    { id: "in_progress", header: "In progress", accessor: (r) => r.in_progress, kind: "enum", cell: (r) => <BoolBadge value={r.in_progress} yes="in progress" />, help: "The event is part of a path an attacker is already walking." },
    { id: "otx_ip", header: "OTX IP", accessor: (r) => r.otx_ip ?? "", cell: (r) => <Text value={r.otx_ip} mono /> },
    { id: "otx_pulses", header: "OTX pulses", accessor: (r) => r.otx_pulses, kind: "number", align: "right" },
    { id: "otx_names", header: "OTX names", accessor: (r) => r.otx_names.join(", "), cell: (r) => <Text value={r.otx_names.join(", ")} /> },
    { id: "otx_tags", header: "OTX tags", accessor: (r) => r.otx_tags.join(", "), cell: (r) => <Text value={r.otx_tags.join(", ")} /> },
    { id: "action", header: "Response action", accessor: (r) => r.action ?? "", kind: "enum", hidden: true, cell: (r) => <Text value={r.action} mono /> },
    { id: "mode", header: "Response mode", accessor: (r) => r.mode ?? "", kind: "enum", hidden: true, cell: (r) => <StatusBadge value={r.mode} /> },
    { id: "delivery", header: "Delivery", accessor: (r) => r.delivery ?? "", kind: "enum", hidden: true, cell: (r) => <StatusBadge value={r.delivery} /> },
    { id: "id", header: "#", accessor: (r) => r.id, kind: "number", align: "right", hidden: true },
  ];
}

function rescoredColumns(): Column<RescoredPath>[] {
  return [
    { id: "path_id", header: "Path", accessor: (r) => r.path_id, cell: (r) => <Text value={r.path_id} mono /> },
    { id: "before", header: "Before", accessor: (r) => r.before, kind: "number", align: "right", cell: (r) => formatScore(r.before) },
    { id: "after", header: "After", accessor: (r) => r.after, kind: "number", align: "right", cell: (r) => <strong>{formatScore(r.after)}</strong> },
    { id: "delta", header: "Change", accessor: (r) => Number((r.after - r.before).toFixed(2)), kind: "number", align: "right", cell: (r) => `+${(r.after - r.before).toFixed(1)}` },
    { id: "band_before", header: "Band before", accessor: (r) => bandOf(r.before), kind: "enum", cell: (r) => <BandBadge value={bandOf(r.before)} /> },
    { id: "band_after", header: "Band after", accessor: (r) => bandOf(r.after), kind: "enum", cell: (r) => <BandBadge value={bandOf(r.after)} /> },
    { id: "T", header: "T (threat)", accessor: (r) => r.T, kind: "number", align: "right", help: "Threat factor raised by correlated alerts." },
    { id: "O", header: "O (observed)", accessor: (r) => r.O, kind: "number", align: "right", help: "Observed-activity factor in the 24 hours." },
  ];
}

function AlertDrawer({ alert, data, onClose }: { alert: AlertRow | null; data: AlertsData; onClose: () => void }) {
  const sessions = alert ? data.sessions.filter((s) => s.principal === alert.actor || s.steps.some((step) => step.rules.includes(alert.rule_id) && step.time === alert.time)) : [];
  return (
    <Drawer
      open={alert !== null}
      onClose={onClose}
      wide
      title={alert ? <><Text value={alert.rule_id} /> {"\u00b7"} <Text value={alert.title} /></> : ""}
      subtitle={alert ? formatTime(alert.time) : undefined}
    >
      {alert && (
        <div className="stack" data-drawer-body="alert">
          <div className="badge-row">
            <SeverityBadge value={alert.severity} />
            {alert.was !== alert.severity && <Badge tone="warn">raised from {alert.was}</Badge>}
            {alert.path_completing && <Badge tone="critical">completes a path</Badge>}
            {alert.in_progress && <Badge tone="high">attack in progress</Badge>}
          </div>
          <FieldList>
            <Field label="Time">{formatTime(alert.time)}</Field>
            <Field label="Rule"><Text value={alert.rule_id} /></Field>
            <Field label="Severity">{alert.severity}</Field>
            <Field label="Original severity">{alert.was}</Field>
            <Field label="Technique"><MitreChips techniques={alert.techniques.filter((t) => t.id === alert.technique)} /></Field>
            <Field label="Also maps to"><MitreChips techniques={alert.also} /></Field>
            <Field label="Tactic"><Text value={alert.tactic} /></Field>
            <Field label="Actor"><Text value={alert.actor} mono /></Field>
            <Field label="Response action"><Text value={alert.action} mono /></Field>
            <Field label="Response mode"><Text value={alert.mode} /></Field>
            <Field label="Delivery"><Text value={alert.delivery} /></Field>
          </FieldList>
          <section>
            <h3>Attack-path relations ({alert.relations.length})</h3>
            {alert.relations.length === 0 ? (
              <p className="muted">This event is not linked to any attack path.</p>
            ) : (
              <ul className="plain-list">
                {alert.relations.map((relation, index) => (
                  <li key={`${relation}-${index}`}><Text value={relation} mono /></li>
                ))}
              </ul>
            )}
          </section>
          <section>
            <h3>OTX threat intelligence</h3>
            {alert.otx_ip === null ? (
              <p className="muted">No source IP to look up.</p>
            ) : (
              <FieldList>
                <Field label="IP"><Text value={alert.otx_ip} mono /></Field>
                <Field label="Pulses">{alert.otx_pulses ?? "\u2014"}</Field>
                <Field label="Names"><Text value={alert.otx_names.join(", ")} /></Field>
                <Field label="Tags"><Text value={alert.otx_tags.join(", ")} /></Field>
              </FieldList>
            )}
          </section>
          <section>
            <h3>MITRE ATT&amp;CK basis</h3>
            <ul className="technique-list">
              {alert.techniques.map((t) => (
                <li key={t.id}>
                  <div className="technique-head"><MitreChips techniques={[t]} /><Text value={t.name} />{t.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{t.source}</Badge>}</div>
                  <p><Text value={t.basis} /></p>
                </li>
              ))}
            </ul>
          </section>
          {sessions.length > 0 && (
            <section>
              <h3>Sessions by this actor</h3>
              <ul className="plain-list">
                {sessions.map((s) => (
                  <li key={s.id}><Text value={`${s.id}: ${s.steps.length} steps, ${formatTime(s.start)} to ${formatTime(s.end)}`} /></li>
                ))}
              </ul>
            </section>
          )}
          <section>
            <h3>Every field of the row</h3>
            <JsonTree value={alert} defaultDepth={0} />
          </section>
        </div>
      )}
    </Drawer>
  );
}

function AlertsBody({ data }: { data: AlertsData }) {
  const { link } = useScan();
  const navigate = useNavigate();
  const query = useQuery();
  const [step, setStep] = useState<{ session: string; step: number } | null>(null);
  const alerts = data.alerts;
  const openId = query.get("open");
  const open = openId === "" ? null : (alerts.find((a) => String(a.id) === openId) ?? null);
  const severity = query.get("severity");
  const filtered = useMemo(() => (severity ? alerts.filter((a) => a.severity === severity) : alerts), [alerts, severity]);

  const bySeverity = tally(alerts, (a) => a.severity);
  const severityData: BarDatum[] = SEVERITY_ORDER.filter((s) => bySeverity.some(([k]) => k === s)).map((s) => ({
    key: s,
    label: s,
    value: bySeverity.find(([k]) => k === s)?.[1] ?? 0,
    color: SEVERITY_COLOR[s] ?? "var(--sev-info)",
  }));
  const ruleData: BarDatum[] = tally(alerts, (a) => a.rule_id).map(([key, value], index) => ({
    key,
    label: `${key} ${alerts.find((a) => a.rule_id === key)?.title ?? ""}`.slice(0, 48),
    value,
    color: seriesColor(index),
  }));
  const tacticData: BarDatum[] = tally(alerts, (a) => a.tactic ?? "not mapped").map(([key, value]) => ({ key, label: titleCase(key), value, color: "var(--chart-7)" }));
  const techniqueData: BarDatum[] = tally(alerts.flatMap((a) => a.techniques), (t) => `${t.id} ${t.name}`).map(([key, value]) => ({ key, label: key, value, color: "var(--chart-4)" }));

  const raised = alerts.filter((a) => a.was !== a.severity).length;
  const picked = step ? data.sessions.find((s) => s.id === step.session)?.steps[step.step] : undefined;
  const pickedSession = step ? data.sessions.find((s) => s.id === step.session) : undefined;
  const refused = data.sessions.reduce((sum, s) => sum + s.steps.filter((x) => x.refused).length, 0);

  return (
    <>
      <MetricGrid>
        <Metric id="alerts" label="Alerts" value={formatNumber(alerts.length)} sub={`from ${formatNumber(data.events)} events`} />
        <Metric id="rules" label="Rules that fired" value={formatNumber(new Set(alerts.map((a) => a.rule_id)).size)} sub={data.skipped.length > 0 ? `${data.skipped.length} skipped` : "none skipped"} />
        <Metric id="critical" label="Critical" value={formatNumber(alerts.filter((a) => a.severity === "critical").length)} tone={alerts.some((a) => a.severity === "critical") ? "critical" : "ok"} />
        <Metric id="raised" label="Raised by correlation" value={formatNumber(raised)} sub="alerts on a known path" />
        <Metric id="completing" label="Complete a path" value={formatNumber(alerts.filter((a) => a.path_completing).length)} tone={alerts.some((a) => a.path_completing) ? "high" : undefined} />
        <Metric id="inprogress" label="In progress" value={formatNumber(alerts.filter((a) => a.in_progress).length)} />
        <Metric id="sessions" label="Sessions" value={formatNumber(data.sessions.length)} sub={`${refused} refused steps`} />
        <Metric id="otx" label="OTX hits" value={formatNumber(alerts.filter((a) => (a.otx_pulses ?? 0) > 0).length)} sub={`mode: ${data.otx_mode ?? "off"}`} />
        <Metric id="rescored" label="Paths re-scored" value={formatNumber(data.paths.length)} />
      </MetricGrid>

      <section className="grid-3" aria-label="Alert charts">
        <Card title="By severity" subtitle="Click a bar to filter the table">
          <BarsChart data={severityData} unit="alerts" ariaLabel="Alerts by severity" selected={new Set(severity ? [severity] : [])} onSelect={(key) => query.set({ severity: severity === key ? null : key })} />
        </Card>
        <Card title="By rule">
          <BarsChart orientation="rows" data={ruleData} unit="alerts" ariaLabel="Alerts by detection rule" />
        </Card>
        <Card title="By tactic">
          <BarsChart orientation="rows" data={tacticData} unit="alerts" ariaLabel="Alerts by ATT&CK tactic" />
        </Card>
      </section>

      <Card title="Alerts" subtitle={`${formatNumber(filtered.length)} of ${formatNumber(alerts.length)} shown. Click a row for everything known about the alert.`}>
        <DataTable
          id="alerts"
          label="Alerts"
          rows={filtered}
          columns={alertColumns()}
          rowKey={(r) => String(r.id)}
          selectedKey={open ? String(open.id) : null}
          onRowClick={(row) => query.set({ open: String(row.id) }, false)}
          initialSort={{ column: "severity", dir: "asc" }}
          pageSize={25}
          emptyText="No alert matches."
        />
      </Card>

      <section className="grid-2" aria-label="Techniques and sessions">
        <Card title="ATT&CK techniques in the alerts" subtitle="The alert's own technique and the extra ones its rule maps to">
          {techniqueData.length === 0 ? <EmptyState title="No technique on these alerts" /> : <BarsChart orientation="rows" data={techniqueData} unit="alerts" ariaLabel="Alerts by ATT&CK technique" />}
        </Card>
        <Card title="Re-scored paths" subtitle="Path score before and after the alerts were joined. Click a bar pair to open the path.">
          {data.paths.length === 0 ? (
            <EmptyState title="No path changed score">No alert touched an attack path in this scan.</EmptyState>
          ) : (
            <CompareBars
              ariaLabel="Attack path scores before and after the alerts"
              data={data.paths.map((p) => ({ key: p.path_id, label: p.path_id.replace("path-", ""), before: p.before, after: p.after, lines: [{ label: "T (threat)", value: p.T }, { label: "O (observed)", value: p.O }, { label: "Path", value: p.path_id }] }))}
              onSelect={(key) => navigate(link(`/paths/${encodeURIComponent(key)}`))}
            />
          )}
        </Card>
      </section>

      {data.paths.length > 0 && (
        <Card title="Re-scored paths, in detail">
          <DataTable
            id="rescored"
            label="Re-scored paths"
            rows={data.paths}
            columns={rescoredColumns()}
            rowKey={(r) => r.path_id}
            onRowClick={(row) => navigate(link(`/paths/${encodeURIComponent(row.path_id)}`))}
            initialSort={{ column: "after", dir: "desc" }}
            pageSize={10}
          />
        </Card>
      )}

      <Card title="Session timeline" subtitle="Each session is the calls one actor made, placed by time and by the ATT&CK tactic of the call.">
        {data.sessions.length === 0 ? (
          <EmptyState title="No sessions were stitched from these events" />
        ) : (
          <>
            <SwimLane sessions={data.sessions} lanes={data.tactic_lanes} selected={step} onSelect={setStep} />
            {picked && pickedSession ? (
              <div className="step-detail" data-panel="step-detail">
                <h3>Step {(step?.step ?? 0) + 1} of <Text value={pickedSession.id} /></h3>
                <FieldList>
                  <Field label="Call"><Text value={picked.operation} mono /></Field>
                  <Field label="Time">{formatTime(picked.time)}</Field>
                  <Field label="Tactic"><Text value={picked.tactic} /></Field>
                  <Field label="Source IP"><Text value={picked.source_ip} mono /></Field>
                  <Field label="Refused">{picked.refused ? "yes, the call was refused" : "no"}</Field>
                  <Field label="Rules fired"><Text value={picked.rules.join(", ")} empty="none" /></Field>
                  <Field label="Graph edges walked"><Text value={picked.edges.join(", ")} empty="none" /></Field>
                  <Field label="Principal"><Text value={pickedSession.principal} mono /></Field>
                </FieldList>
              </div>
            ) : (
              <p className="muted">Click a marker to see the call.</p>
            )}
            <DataTable
              id="sessions"
              label="Sessions"
              rows={data.sessions}
              rowKey={(r) => r.id}
              pageSize={10}
              columns={[
                { id: "id", header: "Session", accessor: (r) => r.id, cell: (r) => <Text value={r.id} mono /> },
                { id: "principal", header: "Principal", accessor: (r) => r.principal, width: "16rem", cell: (r) => <Text value={r.principal} mono /> },
                { id: "start", header: "Start", accessor: (r) => r.start, kind: "date", cell: (r) => formatTime(r.start) },
                { id: "end", header: "End", accessor: (r) => r.end, kind: "date", cell: (r) => formatTime(r.end) },
                { id: "steps", header: "Steps", accessor: (r) => r.steps.length, kind: "number", align: "right" },
                { id: "refused", header: "Refused", accessor: (r) => r.steps.filter((x) => x.refused).length, kind: "number", align: "right" },
                { id: "tactics", header: "Tactics", accessor: (r) => r.tactics.join(", "), cell: (r) => <Text value={r.tactics.join(", ")} /> },
                { id: "source_ips", header: "Source IPs", accessor: (r) => r.source_ips.join(", "), cell: (r) => <Text value={r.source_ips.join(", ")} mono /> },
                { id: "edges_walked", header: "Graph edges walked", accessor: (r) => r.edges_walked.join(", "), cell: (r) => <Text value={r.edges_walked.join(", ")} empty="none" /> },
              ]}
            />
          </>
        )}
      </Card>

      <Card title="Rules that were skipped" subtitle="A rule that could not run is listed here, so silence is not mistaken for safety.">
        {data.skipped.length === 0 ? (
          <p className="muted" data-panel="skipped">Every rule ran.</p>
        ) : (
          <DataTable
            id="skipped-rules"
            label="Skipped rules"
            rows={data.skipped}
            rowKey={(r) => r.rule_id}
            columns={[
              { id: "rule_id", header: "Rule", accessor: (r) => r.rule_id, cell: (r) => <strong>{r.rule_id}</strong> },
              { id: "reason", header: "Reason", accessor: (r) => r.reason, cell: (r) => <Text value={r.reason} /> },
            ]}
          />
        )}
      </Card>

      <AlertDrawer alert={open} data={data} onClose={() => query.set({ open: null }, false)} />
    </>
  );
}

export function Alerts() {
  const { scan } = useScan();
  const alerts = useAlerts(scan);
  return (
    <>
      <PageHeader
        title="Alerts"
        subtitle={scan ? <>Detections on the CloudTrail events of scan <Text value={scan} mono /></> : "No scan selected"}
      />
      {!scan ? (
        <EmptyState title="This workspace has no scans" />
      ) : (
        <Async state={alerts} what="the alerts">
          {(data) =>
            data.available ? (
              <AlertsBody data={data} />
            ) : (
              <EmptyState title="No events file for this scan">
                <p>
                  Alerts come from CloudTrail events saved next to the scan. <Text value={data.reason ?? "There is no events file."} />
                </p>
                <p>
                  Save events as <code>events/&lt;scan name&gt;.json</code> in the workspace and run{" "}
                  <code>pathtrace correlate</code>; this page then lists the alerts, the attack sessions and the paths they re-score.
                </p>
              </EmptyState>
            )
          }
        </Async>
      )}
    </>
  );
}
