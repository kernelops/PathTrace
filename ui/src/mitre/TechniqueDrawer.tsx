import { Link } from "react-router";
import { useMitreTechnique, useResponse } from "../api/hooks";
import type { MitreDetail, MitreEvidence, RunRow } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, BandBadge, SeverityBadge, StatusBadge } from "../components/Badge";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { ErrorNote, Loading } from "../components/layout";
import { Text } from "../components/Text";
import { dash, formatScore, formatTime } from "../lib/format";
import { SOURCE_META, SourceMarkers } from "./sources";

const KIND_TEXT: Record<string, string> = {
  rule: "stated by a rule in this project",
  script: "stated by an attack script in this project",
  "attack-text": "stated in MITRE's own description",
  judgement: "a judgement call",
};

function Evidence({ item, children }: { item: MitreEvidence; children?: React.ReactNode }) {
  return (
    <li className="evidence-item" data-evidence={item.id} data-assumption={item.assumption ? "true" : "false"}>
      <div className="technique-head">
        <strong>{item.id}</strong>
        <Text value={item.title} />
        {item.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{item.evidence_kind}</Badge>}
        {children}
      </div>
      <p>
        <Text value={item.basis} />
      </p>
      {item.assumption && (
        <p data-field="reason">
          <strong>Why it is an assumption: </strong>
          <Text value={item.reason} />
        </p>
      )}
      <p className="muted">
        {KIND_TEXT[item.evidence_kind] ?? item.evidence_kind}. Lives in <Text value={item.file} mono />
        {item.script ? (
          <>
            {" "}
            and <Text value={item.script} mono />
          </>
        ) : null}
        .
      </p>
    </li>
  );
}

function Group({ title, count, id, children, empty }: { title: string; count: number; id: string; children: React.ReactNode; empty: string }) {
  return (
    <section data-section={id} data-count={count}>
      <h3>
        {title} ({count})
      </h3>
      {count === 0 ? <p className="muted">{empty}</p> : children}
    </section>
  );
}

function evidenceFiles(detail: MitreDetail): string[] {
  const files = new Set<string>();
  for (const item of [...detail.planted, ...detail.checks, ...detail.graph]) {
    files.add(item.file);
    if (item.script) files.add(item.script);
  }
  for (const rule of detail.rules) files.add(rule.file);
  if (detail.runs.length > 0) files.add("responses.json (the runs listed above)");
  if (detail.alerts.length > 0 && detail.scan) files.add(`events/${detail.scan}.json (the alerts listed above)`);
  if (detail.scan_paths.length > 0 && detail.scan) files.add(`snapshots/${detail.scan}.json (the attack paths listed above)`);
  return [...files];
}

function TechniqueBody({ detail, runRows }: { detail: MitreDetail; runRows: Map<string, RunRow> }) {
  const { link } = useScan();
  const open = (id: string) => link(`/mitre/${encodeURIComponent(id)}`);
  const files = evidenceFiles(detail);
  return (
    <div className="stack" data-drawer-body="technique" data-technique={detail.id}>
      <div className="badge-row">
        {detail.tactics.map((t) => (
          <Badge key={t.shortname} tone="note">
            {t.name}
          </Badge>
        ))}
        {detail.in_iaas ? <Badge tone="ok">IaaS</Badge> : <Badge tone="muted">not an IaaS technique</Badge>}
        <SourceMarkers sources={detail.sources} />
      </div>
      <FieldList>
        <Field label="ID">
          <Text value={detail.id} mono />
        </Field>
        <Field label="Name">
          <Text value={detail.name} />
        </Field>
        <Field label="Tactics">
          <Text value={detail.tactics.map((t) => t.name).join(", ")} />
        </Field>
        <Field label="Parent">
          {detail.parent ? (
            <Link to={open(detail.parent)} className="mono" data-link="parent">
              {detail.parent}
            </Link>
          ) : (
            <span className="text-empty">{dash} (a technique, not a sub-technique)</span>
          )}
        </Field>
        <Field label="Sub-techniques">
          {detail.children.length === 0 ? (
            <span className="text-empty">{dash}</span>
          ) : (
            <span className="chips">
              {detail.children.map((id) => (
                <Link key={id} to={open(id)} className="chip" data-link="child">
                  {id}
                </Link>
              ))}
            </span>
          )}
        </Field>
        <Field label="Platforms">
          <Text value={detail.platforms.join(", ")} />
        </Field>
        <Field label="Page on attack.mitre.org">
          <Text value={detail.url} mono />
        </Field>
        <Field label="Evidence kinds">
          <Text value={SOURCE_META.filter((m) => detail.sources.includes(m.id)).map((m) => m.label).join(", ")} empty="none: this is a gap" />
        </Field>
      </FieldList>
      <section data-section="description">
        <h3>MITRE description</h3>
        <p data-field="description">
          <Text value={detail.description} />
        </p>
        <p className="muted">The link above is text only: this interface never fetches it.</p>
      </section>
      <Group title="Detection rules" count={detail.rules.length} id="rules" empty="No detection rule names this technique.">
        <ul className="evidence-list">
          {detail.rules.map((rule) => (
            <li key={rule.id} className="evidence-item" data-evidence={rule.id}>
              <div className="technique-head">
                <Link to={link(`/auto-response?tab=rules&rule=${encodeURIComponent(rule.id)}`)} className="mono" data-link="rule">
                  {rule.id}
                </Link>
                <Text value={rule.title} />
                <SeverityBadge value={rule.severity} />
                <Badge tone="muted">{rule.role === "also" ? "also maps" : "main technique"}</Badge>
              </div>
              <p className="muted">
                Tactic <Text value={rule.tactic} />, action <Text value={rule.action} mono />, declared mode <StatusBadge value={rule.mode} />, effective mode <StatusBadge value={rule.effective_mode} />,
                delivery <StatusBadge value={rule.delivery} />. Basis: <Text value={rule.basis} />, in <Text value={rule.file} mono />.
              </p>
            </li>
          ))}
        </ul>
      </Group>
      <Group title="Response actions" count={detail.response_rules.length} id="response" empty="No remediation Lambda acts on this technique's rules.">
        <ul className="chips">
          {detail.response_rules.map((id) => (
            <li key={id}>
              <Link to={link(`/auto-response?tab=rules&rule=${encodeURIComponent(id)}`)} className="chip" data-link="response-rule">
                {id}
              </Link>
            </li>
          ))}
        </ul>
      </Group>
      <Group title="Planted attack paths" count={detail.planted.length} id="planted" empty="No planted attack path (P1 to P12) uses this technique.">
        <ul className="evidence-list">
          {detail.planted.map((item) => (
            <Evidence key={`${item.id}-${item.basis}`} item={item} />
          ))}
        </ul>
      </Group>
      <Group title="Posture checks" count={detail.checks.length} id="checks" empty="No posture check maps to this technique.">
        <ul className="evidence-list">
          {detail.checks.map((item) => (
            <Evidence key={`${item.id}-${item.basis}`} item={item}>
              <Link to={link(`/findings?tab=catalogue&check=${encodeURIComponent(item.id)}`)} className="btn btn-small" data-link="check">
                Open in Findings
              </Link>
              {item.severity && <SeverityBadge value={item.severity} />}
            </Evidence>
          ))}
        </ul>
      </Group>
      <Group title="Graph rules" count={detail.graph.length} id="graph" empty="No rule of the attack graph maps to this technique.">
        <ul className="evidence-list">
          {detail.graph.map((item) => (
            <Evidence key={`${item.id}-${item.basis}`} item={item} />
          ))}
        </ul>
      </Group>
      <Group title="Attack paths in this scan" count={detail.scan_paths.length} id="scan-paths" empty="No attack path of this scan carries the technique.">
        <ul className="evidence-list">
          {detail.scan_paths.map((item) => (
            <li key={item.path_id} className="evidence-item" data-evidence={item.path_id}>
              <div className="technique-head">
                <Link to={link(`/paths/${encodeURIComponent(item.path_id)}`)} className="mono" data-link="path">
                  {item.path_id}
                </Link>
                <BandBadge value={item.band} />
                <span>score {formatScore(item.score)}</span>
              </div>
              <p>
                <Text value={item.route} />
              </p>
            </li>
          ))}
        </ul>
      </Group>
      <Group title="Response runs" count={detail.runs.length} id="runs" empty="No response run came from a rule with this technique.">
        <ul className="evidence-list">
          {detail.runs.map((item) => {
            const row = runRows.get(item.run_id);
            return (
              <li key={item.run_id} className="evidence-item" data-evidence={item.run_id}>
                <div className="technique-head">
                  <Link to={link(`/response?open=${encodeURIComponent(item.run_id)}`)} className="mono" data-link="run">
                    {item.run_id}
                  </Link>
                  <strong>{item.rule_id}</strong>
                  <StatusBadge value={item.status} />
                  <Text value={item.action} mono />
                </div>
                <p className="muted">
                  t0 {formatTime(item.time)}
                  {row ? (
                    <>
                      . Resource <Text value={row.resource} mono />. Detail <Text value={row.detail} empty="none" />
                    </>
                  ) : null}
                </p>
              </li>
            );
          })}
        </ul>
      </Group>
      <Group title="Alerts" count={detail.alerts.length} id="alerts" empty={detail.scan ? "No alert of this scan carries the technique (or the scan has no events file)." : "No scan is selected."}>
        <ul className="evidence-list">
          {detail.alerts.map((item, index) => (
            <li key={`${item.rule_id}-${item.time}-${index}`} className="evidence-item" data-evidence={`${item.rule_id}-${index}`}>
              <div className="technique-head">
                <Link to={link("/alerts")} data-link="alert">
                  {item.rule_id}
                </Link>
                <span>{formatTime(item.time)}</span>
              </div>
            </li>
          ))}
        </ul>
      </Group>
      <section data-section="where">
        <h3>Where the evidence lives</h3>
        {files.length === 0 ? (
          <p className="muted">There is no evidence: nothing in this repository or workspace refers to this technique.</p>
        ) : (
          <ul className="plain-list" data-list="evidence-files">
            {files.map((file) => (
              <li key={file}>
                <Text value={file} mono />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

/** The side panel for one technique, opened by /mitre/:techniqueId. */
export function TechniqueDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { scan } = useScan();
  const detail = useMitreTechnique(id, scan);
  const response = useResponse();
  const runRows = new Map((response.data?.runs ?? []).map((run) => [run.run_id, run]));
  return (
    <Drawer
      open={id !== null}
      onClose={onClose}
      wide
      title={detail.data ? <><Text value={detail.data.id} mono /> {"\u00b7"} <Text value={detail.data.name} /></> : <Text value={id} mono />}
      subtitle={detail.data?.parent ? `Sub-technique of ${detail.data.parent}` : "ATT&CK technique"}
    >
      {detail.error && !detail.data ? <ErrorNote error={detail.error} onRetry={detail.reload} /> : !detail.data ? <Loading what="the technique" /> : <TechniqueBody detail={detail.data} runRows={runRows} />}
    </Drawer>
  );
}
