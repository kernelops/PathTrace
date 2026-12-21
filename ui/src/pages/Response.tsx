import { useId, useMemo, useState } from "react";
import { ApiError, apiUrl, getJson, postJson } from "../api/client";
import { useResponse, useRunDetail } from "../api/hooks";
import type { DeliveryStats, ExecutorInfo, GateAnswer, ResponseAnswer, RunRow, RunVerify, Stats } from "../api/types";
import { useScan } from "../app/ScanContext";
import { BarsChart, type BarDatum } from "../charts/BarsChart";
import { seriesColor } from "../charts/common";
import { Distribution, type DistGroup } from "../charts/Distribution";
import { Badge, SeverityBadge, StatusBadge } from "../components/Badge";
import { DataTable } from "../components/DataTable";
import { Drawer } from "../components/Drawer";
import { ToggleChips } from "../components/controls";
import { Async, Card, EmptyState, ErrorNote, Loading, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { AttrTable } from "../graph/DetailPanel";
import { JsonTree } from "../components/JsonTree";
import { dash, formatDuration, formatNumber, formatTime, titleCase } from "../lib/format";
import { toggleInList, useQuery } from "../lib/params";
import { runColumns } from "./runs/columns";
import { RunDetail } from "./runs/RunDetail";

const STATUS_COLOR: Record<string, string> = {
  awaiting_approval: "var(--sev-medium)",
  approved: "var(--chart-1)",
  done: "var(--sev-low)",
  denied: "var(--sev-info)",
  failed: "var(--sev-critical)",
  undone: "var(--chart-7)",
};

function messageOf(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : String(error);
}

type Notice = { kind: "ok" | "error"; text: string };

/** The executor, and why the buttons are off when there is none. */
function ExecutorBanner({ executor }: { executor: ExecutorInfo }) {
  if (executor.enabled) {
    return (
      <div className="banner banner-info panel-banner" role="status" data-panel="executor" data-enabled="true">
        <div>
          <strong>Executor connected: </strong>
          <Text value={executor.label} />. To approve or undo, type {executor.mfa_required ? "a six-digit MFA code" : "the id of the patch"}. Approve and
          Undo are the only buttons in this interface that can change the AWS account, and Approve first checks the patch with the verifier.
        </div>
      </div>
    );
  }
  return (
    <div className="banner banner-warn panel-banner" role="status" data-panel="executor" data-enabled="false">
      <div>
        <strong>Approve, Deny and Undo are switched off. </strong>
        <span data-why-disabled="true">
          <Text value={executor.error ? `The executor could not be loaded: ${executor.error}` : (executor.why_disabled ?? "No executor is connected.")} />
        </span>
        <p>
          Start the interface with <code>{executor.env_var}=demo</code> (a stand-in that changes nothing), <code>demo-mfa</code> (the same, asking for a six-digit
          code) or <code>make live-dashboard</code> for the real executor. The runs below are still shown and can be checked with the verifier.
        </p>
      </div>
    </div>
  );
}

function VerifyResult({ result }: { result: RunVerify }) {
  const tone = result.status === "pass" ? "ok" : result.status === "fail" ? "err" : "warn";
  return (
    <div className="verify-result" data-panel="verify-result" data-status={result.status}>
      <div className="badge-row">
        <Badge tone={tone}>{result.status === "cannot_check" ? "cannot check" : result.status}</Badge>
        <span>
          Scan <Text value={result.scan} mono />
        </span>
        {result.complete !== undefined && <Badge tone={result.complete ? "ok" : "warn"}>{result.complete ? "complete" : "not complete"}</Badge>}
      </div>
      {result.feedback && (
        <p>
          <Text value={result.feedback} />
        </p>
      )}
      {result.checks && (
        <ul className="plain-list verify-checks">
          {result.checks.map((check) => (
            <li key={check.id} data-check={check.id} data-status={check.status}>
              <Badge tone={check.status === "pass" ? "ok" : check.status === "fail" ? "err" : "muted"}>{check.id}</Badge> <Text value={check.name} />: <Text value={check.reason} />
            </li>
          ))}
        </ul>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="plain-list">
          {result.warnings.map((warning) => (
            <li key={warning}>
              <Badge tone="warn">warning</Badge> <Text value={warning} />
            </li>
          ))}
        </ul>
      )}
      {result.replay_size !== undefined && (
        <p className="muted">
          Replay set: {result.replay_applicable} of {result.replay_size} cases apply to this patch.
        </p>
      )}
    </div>
  );
}

interface GateProps {
  executor: ExecutorInfo;
  scan: string | null;
  token: string;
  onDone: (text: string) => void;
  onOpen: (runId: string) => void;
}

/** The confirmation box: a six-digit code with MFA, the patch id otherwise. It refuses nothing itself; the server's gate does. */
function ConfirmField({
  prompt,
  mfa,
  value,
  onChange,
  disabled,
  runId,
}: {
  prompt: string;
  mfa: boolean;
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
  runId: string;
}) {
  const id = useId();
  return (
    <label className="form-field" htmlFor={id}>
      <span className="form-label" data-confirm-label={runId}>
        {prompt}
      </span>
      <input
        id={id}
        data-confirm={runId}
        type={mfa ? "password" : "text"}
        inputMode={mfa ? "numeric" : undefined}
        maxLength={mfa ? 6 : undefined}
        autoComplete={mfa ? "one-time-code" : "off"}
        spellCheck={false}
        value={value}
        disabled={disabled}
        // digits only for a code, so a letter never lands in the box
        onChange={(event) => onChange(mfa ? event.target.value.replace(/\D/g, "").slice(0, 6) : event.target.value)}
      />
    </label>
  );
}

function ApprovalCard({ run, executor, scan, token, onDone, onOpen }: GateProps & { run: RunRow }) {
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState<"verify" | "approve" | "deny" | null>(null);
  const [verify, setVerify] = useState<RunVerify | null>(null);
  const [error, setError] = useState<string | null>(null);
  const off = !executor.enabled;
  const call = async (what: "verify" | "approve" | "deny") => {
    setBusy(what);
    setError(null);
    try {
      const id = encodeURIComponent(run.run_id);
      if (what === "verify") {
        setVerify(await getJson<RunVerify>(apiUrl(`/api/response/runs/${id}/verify`, scan ? { scan } : {})));
      } else if (what === "approve") {
        const answer = await postJson<GateAnswer>(`/api/response/runs/${id}/approve`, { confirmation, scan }, token);
        setConfirmation("");
        onDone(`Approved ${run.run_id}${run.patch_id ? ` (${run.patch_id})` : ""}. Its status is now ${answer.status}.`);
      } else {
        const answer = await postJson<GateAnswer>(`/api/response/runs/${id}/deny`, {}, token);
        onDone(`Denied ${run.run_id}. Its status is now ${answer.status}.`);
      }
    } catch (failure) {
      setError(messageOf(failure));
    } finally {
      setBusy(null);
    }
  };
  return (
    <li className="gate-card" data-gate="approve" data-run={run.run_id}>
      <div className="gate-head">
        <button type="button" className="link-button mono" onClick={() => onOpen(run.run_id)}>
          {run.run_id}
        </button>
        <SeverityBadge value={run.severity} />
        <Text value={`${run.rule_id} ${run.title}`} />
        <span className="muted">
          on <Text value={run.resource} mono />
        </span>
      </div>
      <p>
        Action <Text value={run.action} mono />, mode <Text value={run.mode} />, waiting since <Text value={formatTime(run.t2 ?? run.t0)} />.
      </p>
      {run.patch && (
        <div className="gate-patch" data-panel="patch">
          <p>
            Patch <Text value={run.patch.patch_id} mono /> for path <Text value={run.patch.target_path} mono />, made by <Text value={run.patch.generator} />.
          </p>
          <p>
            <Text value={run.patch.rationale} />
          </p>
          {run.patch_ops.map((op, index) => (
            <AttrTable key={index} attrs={op} label={`Operation ${index + 1} of ${run.patch_id}`} />
          ))}
        </div>
      )}
      <div className="gate-controls">
        <button type="button" className="btn" disabled={busy !== null} onClick={() => void call("verify")} data-action="verify">
          {busy === "verify" ? "Checking..." : "Check with verifier"}
        </button>
        <ConfirmField
          prompt={run.approve_prompt ?? (executor.mfa_required ? `MFA code to apply ${run.patch_id}` : `Type ${run.patch_id} to confirm`)}
          mfa={executor.mfa_required}
          value={confirmation}
          onChange={setConfirmation}
          disabled={off}
          runId={run.run_id}
        />
        <button
          type="button"
          className="btn btn-primary"
          disabled={off || busy !== null || !run.can_approve}
          title={off ? (executor.why_disabled ?? "No executor is connected.") : undefined}
          onClick={() => void call("approve")}
          data-action="approve"
        >
          {busy === "approve" ? "Applying..." : "Approve and apply"}
        </button>
        <button
          type="button"
          className="btn"
          disabled={off || busy !== null || !run.can_deny}
          title={off ? (executor.why_disabled ?? "No executor is connected.") : undefined}
          onClick={() => void call("deny")}
          data-action="deny"
        >
          Deny
        </button>
      </div>
      {off && (
        <p className="muted" data-note="disabled">
          Switched off: <Text value={executor.why_disabled ?? "No executor is connected."} />
        </p>
      )}
      {error && (
        <p className="gate-error" role="alert" data-gate-error={run.run_id}>
          <strong>Refused: </strong>
          <Text value={error} />
        </p>
      )}
      {verify && <VerifyResult result={verify} />}
    </li>
  );
}

function UndoCard({ run, executor, token, onDone, onOpen }: GateProps & { run: RunRow }) {
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const off = !executor.enabled;
  const undo = async () => {
    setBusy(true);
    setError(null);
    try {
      const answer = await postJson<GateAnswer>(`/api/response/runs/${encodeURIComponent(run.run_id)}/undo`, { confirmation }, token);
      setConfirmation("");
      onDone(`Undid ${run.run_id}. Its status is now ${answer.status}.`);
    } catch (failure) {
      setError(messageOf(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <li className="gate-card" data-gate="undo" data-run={run.run_id}>
      <div className="gate-head">
        <button type="button" className="link-button mono" onClick={() => onOpen(run.run_id)}>
          {run.run_id}
        </button>
        <StatusBadge value={run.status} />
        <Text value={`${run.rule_id} ${run.title}`} />
        <span className="muted">
          on <Text value={run.resource} mono />
        </span>
      </div>
      {run.undo && (
        <>
          <p>
            Undo record for <Text value={run.undo.patch_id} mono />, applied <Text value={formatTime(run.undo.applied_at)} />, {run.undo.steps.length} step
            {run.undo.steps.length === 1 ? "" : "s"}.
          </p>
          <JsonTree value={run.undo.steps} defaultDepth={0} />
        </>
      )}
      <div className="gate-controls">
        <ConfirmField
          prompt={run.undo_prompt ?? (executor.mfa_required ? `MFA code to undo ${run.undo_patch_id}` : `Type ${run.undo_patch_id} to confirm`)}
          mfa={executor.mfa_required}
          value={confirmation}
          onChange={setConfirmation}
          disabled={off}
          runId={run.run_id}
        />
        <button
          type="button"
          className="btn btn-primary"
          disabled={off || busy}
          title={off ? (executor.why_disabled ?? "No executor is connected.") : undefined}
          onClick={() => void undo()}
          data-action="undo"
        >
          {busy ? "Undoing..." : "Undo this change"}
        </button>
      </div>
      {off && (
        <p className="muted" data-note="disabled">
          Switched off: <Text value={executor.why_disabled ?? "No executor is connected."} />
        </p>
      )}
      {error && (
        <p className="gate-error" role="alert" data-gate-error={run.run_id}>
          <strong>Refused: </strong>
          <Text value={error} />
        </p>
      )}
    </li>
  );
}

const stat = (value: number | undefined | null): string => (value === undefined || value === null ? dash : formatDuration(value));

function StatCells({ stats }: { stats: Stats | null | undefined }) {
  return (
    <>
      <td className="num">{stats ? formatNumber(stats.n) : dash}</td>
      <td className="num">{stat(stats?.median)}</td>
      <td className="num">{stat(stats?.p95)}</td>
      <td className="num">{stat(stats?.max)}</td>
    </>
  );
}

function GroupTable({ id, label, groups }: { id: string; label: string; groups: Record<string, DeliveryStats> }) {
  const keys = Object.keys(groups);
  if (keys.length === 0) return <p className="muted">No runs.</p>;
  return (
    <div className="table-scroll">
      <table className="table stat-table" data-list={id} aria-label={label}>
        <thead>
          <tr>
            <th rowSpan={2} scope="col">
              {label}
            </th>
            <th rowSpan={2} scope="col" className="num">
              Runs
            </th>
            <th colSpan={4} scope="colgroup">
              MTTD
            </th>
            <th colSpan={4} scope="colgroup">
              MTTR
            </th>
          </tr>
          <tr>
            {["n", "median", "p95", "max", "n", "median", "p95", "max"].map((name, index) => (
              <th key={`${name}-${index}`} scope="col" className="num">
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => (
            <tr key={key} data-group={key}>
              <th scope="row">
                <StatusBadge value={key} />
              </th>
              <td className="num">{groups[key]?.runs}</td>
              <StatCells stats={groups[key]?.mttd} />
              <StatCells stats={groups[key]?.mttr} />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function distGroups(data: ResponseAnswer, field: "mttd_s" | "mttr_s"): DistGroup[] {
  const stats = field === "mttd_s" ? "mttd" : "mttr";
  return Object.keys(data.by_delivery).map((delivery, index) => ({
    key: delivery,
    label: titleCase(delivery),
    color: seriesColor(index),
    stats: data.by_delivery[delivery]?.[stats] ?? null,
    points: data.runs
      .filter((run) => run.delivery === delivery && run[field] !== null)
      .map((run) => ({
        key: run.run_id,
        value: run[field] as number,
        title: run.run_id,
        lines: [
          { label: "Rule", value: run.rule_id },
          { label: "Severity", value: run.severity },
          { label: "Mode", value: run.mode },
          { label: "Status", value: run.status },
          { label: "Resource", value: run.resource },
        ],
      })),
  }));
}

function RunDrawer({ runId, onClose }: { runId: string | null; onClose: () => void }) {
  const run = useRunDetail(runId);
  return (
    <Drawer open={runId !== null} onClose={onClose} wide title={runId ? <Text value={runId} mono /> : ""} subtitle={run.data ? <Text value={`${run.data.rule_id} ${run.data.title}`} /> : undefined}>
      {run.error && !run.data ? <ErrorNote error={run.error} onRetry={run.reload} /> : !run.data ? <Loading what="the run" /> : <RunDetail run={run.data} where="response" />}
    </Drawer>
  );
}

function ResponseBody({ data, reload }: { data: ResponseAnswer; reload: () => void }) {
  const { scan, session } = useScan();
  const query = useQuery();
  const [notice, setNotice] = useState<Notice | null>(null);
  const statusText = query.get("status");
  const statuses = useMemo(() => statusText.split(",").filter(Boolean), [statusText]);
  const open = query.get("open") || null;
  const runs = useMemo(() => (statuses.length === 0 ? data.runs : data.runs.filter((run) => statuses.includes(run.status))), [data.runs, statuses]);
  const done = (text: string) => {
    setNotice({ kind: "ok", text });
    reload();
  };
  const gate: GateProps = { executor: data.executor, scan, token: session.token, onDone: done, onOpen: (id) => query.set({ open: id }, false) };
  // a status no run has is left out of the chart (a bar of length zero shows nothing); the chips below the chart list all six
  const statusData: BarDatum[] = data.statuses
    .filter((status) => (data.counts[status] ?? 0) > 0)
    .map((status) => ({
      key: status,
      label: titleCase(status),
      value: data.counts[status] ?? 0,
      color: STATUS_COLOR[status] ?? "var(--chart-8)",
    }));
  const kindData: BarDatum[] = [
    ...Object.entries(data.by_delivery).map(([key, group], index) => ({ key: `delivery-${key}`, label: `${titleCase(key)} delivery`, value: group.runs, color: seriesColor(index) })),
    ...Object.entries(data.by_mode).map(([key, group], index) => ({ key: `mode-${key}`, label: `${titleCase(key)} mode`, value: group.runs, color: seriesColor(index + 2) })),
  ];
  const withTimes = (field: "mttd_s" | "mttr_s") => data.runs.filter((run) => run[field] !== null).length;
  return (
    <>
      <ExecutorBanner executor={data.executor} />
      {notice && (
        <p className="gate-notice" role="status" data-panel="gate-notice" data-kind={notice.kind}>
          <Text value={notice.text} />
        </p>
      )}
      <MetricGrid>
        <Metric id="runs" label="Runs" value={formatNumber(data.runs.length)} sub={`${data.runs.filter((r) => r.has_patch).length} carry a patch`} />
        <Metric id="awaiting" label="Awaiting approval" value={formatNumber(data.counts.awaiting_approval ?? 0)} tone={(data.counts.awaiting_approval ?? 0) > 0 ? "warn" : "ok"} />
        <Metric id="undoable" label="Can be undone" value={formatNumber(data.undoable.length)} />
        <Metric id="mttd-median" label="MTTD median" value={stat(data.mttd?.median)} sub="event to alert, t2 - t0" hint="Mean time to detect: the median over the runs" />
        <Metric id="mttd-p95" label="MTTD p95" value={stat(data.mttd?.p95)} sub="95th percentile" />
        <Metric id="mttd-max" label="MTTD max" value={stat(data.mttd?.max)} sub="slowest run" />
        <Metric id="mttd-n" label="MTTD n" value={formatNumber(data.mttd?.n ?? 0)} sub={`${withTimes("mttd_s")} runs with t2`} />
        <Metric id="mttr-median" label="MTTR median" value={stat(data.mttr?.median)} sub="event to verified fix, t4 - t0" hint="Mean time to respond: the median over the runs that reached t4" />
        <Metric id="mttr-p95" label="MTTR p95" value={stat(data.mttr?.p95)} sub="95th percentile" />
        <Metric id="mttr-max" label="MTTR max" value={stat(data.mttr?.max)} sub="slowest run" />
        <Metric id="mttr-n" label="MTTR n" value={formatNumber(data.mttr?.n ?? 0)} sub={data.mttr ? `${withTimes("mttr_s")} runs reached t4` : "no run reached t4"} />
        <Metric
          id="slowest"
          label="Slowest interval"
          value={data.slowest_step ? data.slowest_step.step : dash}
          text
          sub={data.slowest_step ? `median ${formatDuration(data.slowest_step.median_s)}` : undefined}
        />
      </MetricGrid>

      <section className="grid-2" aria-label="Approvals">
        <Card
          title={`Approval queue (${data.queue.length})`}
          subtitle="Runs whose rule asks a person. Check the patch with the verifier, then approve or deny."
          id="approval-queue"
        >
          {data.queue.length === 0 ? (
            <p className="muted" data-panel="queue-empty">
              Nothing is waiting for approval.
            </p>
          ) : (
            <ul className="gate-list" data-list="queue">
              {data.queue.map((run) => (
                <ApprovalCard key={run.run_id} run={run} {...gate} />
              ))}
            </ul>
          )}
        </Card>
        <Card title={`Undo (${data.undoable.length})`} subtitle="Changes that carry an undo record. Undoing restores the state before the change." id="undo-list">
          {data.undoable.length === 0 ? (
            <p className="muted" data-panel="undo-empty">
              No run has an undo record that can still be used.
            </p>
          ) : (
            <ul className="gate-list" data-list="undo">
              {data.undoable.map((run) => (
                <UndoCard key={run.run_id} run={run} {...gate} />
              ))}
            </ul>
          )}
        </Card>
      </section>

      <section className="grid-2" aria-label="Status and kind">
        <Card title="Runs by status" subtitle="Click a bar to filter the table. A click on Approve, Deny or Undo changes the status here.">
          <BarsChart
            orientation="rows"
            data={statusData}
            unit="runs"
            ariaLabel="Runs by status"
            selected={new Set(statuses)}
            onSelect={(key) => query.set({ status: toggleInList(statuses, key) })}
          />
        </Card>
        <Card title="Runs by delivery and by mode" subtitle="Delivery is how the event reached the plane. Mode is what the rule asks for.">
          <BarsChart orientation="rows" data={kindData} unit="runs" ariaLabel="Runs by delivery and by mode" />
        </Card>
      </section>
      <Card title="MTTD and MTTR by delivery and by mode" subtitle="n is the number of runs with that time; max is the slowest run." id="group-stats">
        <GroupTable id="by-delivery" label="Delivery" groups={data.by_delivery} />
        <GroupTable id="by-mode" label="Mode" groups={data.by_mode} />
      </Card>

      <section className="grid-2" aria-label="Distributions">
        <Card title="MTTD for each run, by delivery" subtitle="Time from the event to the alert. Click a dot to open the run.">
          <Distribution groups={distGroups(data, "mttd_s")} ariaLabel="MTTD distribution by delivery" onSelect={(key) => query.set({ open: key }, false)} selected={open} />
        </Card>
        <Card title="MTTR for each run, by delivery" subtitle="Time from the event to the verified fix. Runs that never reached t4 have none.">
          <Distribution groups={distGroups(data, "mttr_s")} ariaLabel="MTTR distribution by delivery" onSelect={(key) => query.set({ open: key }, false)} selected={open} />
        </Card>
      </section>

      <Card title="Runs" subtitle={`${formatNumber(runs.length)} of ${formatNumber(data.runs.length)} shown. Click a row for everything known about the run.`} id="runs-card">
        <DataTable
          id="runs"
          label="Response runs"
          rows={runs}
          columns={runColumns<RunRow>()}
          rowKey={(row) => row.run_id}
          selectedKey={open}
          onRowClick={(row) => query.set({ open: row.run_id }, false)}
          initialSort={{ column: "t0", dir: "desc" }}
          pageSize={25}
          exportName="response-runs"
          emptyText="No run matches."
          toolbar={
            <ToggleChips
              label="Status"
              options={data.statuses.map((status) => ({ value: status, label: titleCase(status), count: data.counts[status] ?? 0, color: STATUS_COLOR[status] }))}
              selected={new Set(statuses)}
              onToggle={(value) => query.set({ status: toggleInList(statuses, value) })}
            />
          }
        />
      </Card>

      <Card title="Audit log of this session" subtitle="Who clicked what. Kept in memory: it ends when the server stops. The durable record is the audit table in AWS.">
        {data.log.length === 0 ? (
          <p className="muted" data-panel="log-empty">
            Nothing was approved, denied or undone in this session.
          </p>
        ) : (
          <ol className="audit-log" data-list="audit-log">
            {data.log.map((line, index) => (
              <li key={`${index}-${line}`}>
                <Text value={line} mono />
              </li>
            ))}
          </ol>
        )}
      </Card>
      <RunDrawer runId={open} onClose={() => query.set({ open: null }, false)} />
    </>
  );
}

export function Response() {
  const { scan } = useScan();
  const response = useResponse();
  return (
    <>
      <PageHeader
        title="Response"
        subtitle={
          <>
            Runs of the response plane, the approval queue and undo. Scan <Text value={scan} mono empty="none" /> is used to check patches.
          </>
        }
        actions={
          <button type="button" className="btn" onClick={response.reload} data-action="refresh">
            Refresh
          </button>
        }
      />
      <Async state={response} what="the response runs">
        {(data) =>
          data.available ? (
            <ResponseBody data={data} reload={response.reload} />
          ) : (
            <>
              <ExecutorBanner executor={data.executor} />
              <EmptyState title="No response runs">
                <p>
                  <Text value={data.reason ?? "There is no responses.json in the workspace."} /> Export the runs with <code>pathtrace respond export</code> and save the file as{" "}
                  <code>responses.json</code> in the workspace.
                </p>
              </EmptyState>
            </>
          )
        }
      </Async>
    </>
  );
}
