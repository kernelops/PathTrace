import { Link } from "react-router";
import type { EventPattern, RunFull } from "../../api/types";
import { useScan } from "../../app/ScanContext";
import { Waterfall } from "../../charts/Waterfall";
import { Badge, MitreChips, SeverityBadge, StatusBadge } from "../../components/Badge";
import { Field, FieldList } from "../../components/Drawer";
import { AttrTable } from "../../graph/DetailPanel";
import { JsonTree } from "../../components/JsonTree";
import { Text } from "../../components/Text";
import { dash, formatDuration, formatTime } from "../../lib/format";

/** The event names and sources an EventBridge pattern asks for, as lists of plain strings. */
export function patternFacts(pattern: EventPattern | null | undefined): { sources: string[]; names: string[]; types: string[] } {
  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []);
  const detail = pattern && typeof pattern.detail === "object" && pattern.detail !== null ? (pattern.detail as Record<string, unknown>) : {};
  return {
    sources: [...strings(pattern?.source), ...strings(detail.eventSource)],
    names: strings(detail.eventName),
    types: strings(pattern?.["detail-type"]),
  };
}

function Section({ title, id, children }: { title: string; id: string; children: React.ReactNode }) {
  return (
    <section data-run-section={id}>
      <h3>{title}</h3>
      {children}
    </section>
  );
}

/**
 * Everything the page knows about one run: its fields, the four intervals as a waterfall, the rule and the
 * event that started it, the techniques, the route and the safeguards, the change and how to undo it.
 */
export function RunDetail({
  run,
  where,
  onShowOnPipeline,
}: {
  run: RunFull;
  where: "response" | "auto-response";
  /** On the Auto-response page: switch the pipeline diagram to this run. */
  onShowOnPipeline?: () => void;
}) {
  const { link } = useScan();
  const facts = patternFacts(run.rule.pattern);
  const target = where === "response" ? "/auto-response" : "/response";
  return (
    <div className="stack" data-drawer-body="run" data-run-id={run.run_id}>
      <div className="badge-row">
        <SeverityBadge value={run.severity} />
        <StatusBadge value={run.status} />
        <StatusBadge value={run.delivery} />
        <Badge tone="note">{run.effective_route}</Badge>
        {run.status !== run.file_status && <Badge tone="warn">changed in this session</Badge>}
      </div>
      <FieldList>
        <Field label="Run"><Text value={run.run_id} mono /></Field>
        <Field label="Rule"><Text value={`${run.rule_id} ${run.title}`} /></Field>
        <Field label="Severity">{run.severity}</Field>
        <Field label="Resource"><Text value={run.resource} mono /></Field>
        <Field label="Action"><Text value={run.action} mono /></Field>
        <Field label="Mode">{run.mode}</Field>
        <Field label="Status">{run.status}</Field>
        <Field label="Status in file">{run.file_status}</Field>
        <Field label="Delivery">{run.delivery}</Field>
        <Field label="t0 event">{formatTime(run.t0)}</Field>
        <Field label="t1 received">{formatTime(run.t1)}</Field>
        <Field label="t2 alerted">{formatTime(run.t2)}</Field>
        <Field label="t3 acted">{formatTime(run.t3)}</Field>
        <Field label="t4 verified">{formatTime(run.t4)}</Field>
        <Field label="MTTD (t2 - t0)">{formatDuration(run.mttd_s)}</Field>
        <Field label="MTTR (t4 - t0)">{formatDuration(run.mttr_s)}</Field>
        <Field label="Patch">{run.has_patch ? <Text value={run.patch_id} mono /> : "none"}</Field>
        <Field label="Undo record">{run.has_undo ? <Text value={run.undo_patch_id} mono /> : "none"}</Field>
        <Field label="Detail"><Text value={run.detail} /></Field>
      </FieldList>
      <Section title="Time from event to fix" id="waterfall">
        <Waterfall intervals={run.intervals} ariaLabel={`Intervals of ${run.run_id}`} />
        <p className="muted">
          Each bar starts where the one before ended. A bar that says "not reached" has no end time in the file.
        </p>
      </Section>
      <Section title="What started it" id="trigger">
        <FieldList>
          <Field label="Rule"><Text value={run.rule.title} /></Field>
          <Field label="Predicate"><Text value={run.rule.predicate} mono /></Field>
          <Field label="Delivery of the event"><Text value={run.rule.delivery} /></Field>
          <Field label="Event source"><Text value={facts.sources.join(", ")} mono empty="none (found by the poll)" /></Field>
          <Field label="Event names"><Text value={facts.names.join(", ")} mono empty="none (found by the poll)" /></Field>
          <Field label="Detail type"><Text value={facts.types.join(", ")} empty="none" /></Field>
          <Field label="ATT&CK tactic"><Text value={run.rule.attack?.tactic} /></Field>
        </FieldList>
        {run.rule.pattern ? (
          <JsonTree value={run.rule.pattern} defaultDepth={0} />
        ) : (
          <p className="muted">This rule has no EventBridge pattern: its events are read by the poll function.</p>
        )}
      </Section>
      <Section title="MITRE ATT&CK" id="mitre">
        {run.technique.length === 0 ? (
          <p className="muted">The rule maps to no technique.</p>
        ) : (
          <ul className="technique-list">
            {run.technique.map((t) => (
              <li key={t.id}>
                <div className="technique-head">
                  <MitreChips techniques={[t]} />
                  <Text value={t.name} />
                  {t.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{t.source}</Badge>}
                </div>
                <p><Text value={t.basis} /></p>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="Mode and route" id="route">
        <FieldList>
          <Field label="Declared mode">{run.declared_mode}</Field>
          <Field label="What the plane did">{run.effective_route}</Field>
          <Field label="Why"><Text value={run.route_basis} /></Field>
          <Field label="Lambda"><Text value={run.lambda} mono empty="none: this action is only recorded" /></Field>
          <Field label="Operation"><Text value={run.operation} mono /></Field>
          {run.why_manual && <Field label="Why only recorded"><Text value={run.why_manual} /></Field>}
        </FieldList>
      </Section>
      <Section title="State machine path" id="state-path">
        <p className="muted">Marked inferred: {run.state_path_basis}. The file keeps five times per run, not each state.</p>
        <ol className="state-path" data-state-path={run.state_path.join(",")}>
          {run.state_path.map((state, index) => (
            <li key={`${state}-${index}`}><Text value={state} mono /></li>
          ))}
        </ol>
      </Section>
      <Section title="Safeguards" id="safeguards">
        <table className="attr-table attr-table-wide" data-attr-table="safeguards">
          <thead>
            <tr><th scope="col">Safeguard</th><th scope="col">Configured</th><th scope="col">Outcome for this run</th></tr>
          </thead>
          <tbody>
            {run.safeguards.map((item) => (
              <tr key={item.id} data-safeguard={item.id}>
                <th scope="row"><Text value={item.name} /></th>
                <td><Text value={item.configured} mono /></td>
                <td><Text value={item.outcome} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title="Before and after" id="change">
        <FieldList>
          <Field label="Intended state after"><Text value={run.intended_after} empty="not recorded" /></Field>
          <Field label="State before the change">
            {run.before_state.length === 0 ? <span className="text-empty">{dash} not recorded (nothing was changed, or no undo record)</span> : <JsonTree value={run.before_state} defaultDepth={1} />}
          </Field>
          <Field label="Verification"><Text value={run.verification.evidence} /></Field>
        </FieldList>
      </Section>
      {run.patch && (
        <Section title="Patch" id="patch">
          <FieldList>
            <Field label="Patch id"><Text value={run.patch.patch_id} mono /></Field>
            <Field label="Target path"><Text value={run.patch.target_path} mono /></Field>
            <Field label="Generator"><Text value={run.patch.generator} /></Field>
            <Field label="Rationale"><Text value={run.patch.rationale} /></Field>
          </FieldList>
          {run.patch_ops.map((op, index) => (
            <AttrTable key={index} attrs={op} label={`Patch operation ${index + 1}`} />
          ))}
        </Section>
      )}
      {run.undo && (
        <Section title="Undo record" id="undo">
          <FieldList>
            <Field label="Patch id"><Text value={run.undo.patch_id} mono /></Field>
            <Field label="Applied at">{formatTime(run.undo.applied_at)}</Field>
            <Field label="Steps">{run.undo.steps.length}</Field>
          </FieldList>
          <JsonTree value={run.undo.steps} defaultDepth={1} />
        </Section>
      )}
      <p className="btn-row">
        {onShowOnPipeline && (
          <button type="button" className="btn" onClick={onShowOnPipeline} data-action="show-on-pipeline">
            Show this run on the pipeline
          </button>
        )}
        {where === "response" && (
          <Link className="btn" to={link(`/auto-response?show=${encodeURIComponent(run.run_id)}`)} data-link="pipeline">
            Show this run on the pipeline
          </Link>
        )}
        <Link
          className="btn"
          to={link(where === "response" ? `/auto-response?tab=runs&run=${encodeURIComponent(run.run_id)}` : `/response?open=${encodeURIComponent(run.run_id)}`)}
          data-link={target}
        >
          {where === "response" ? "Open in Auto-response" : "Approve, deny or undo on the Response page"}
        </Link>
      </p>
      <Section title="Every field of the run" id="json">
        <JsonTree value={run} defaultDepth={0} />
      </Section>
    </div>
  );
}
