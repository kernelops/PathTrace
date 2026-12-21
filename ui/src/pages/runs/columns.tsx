import type { RunFull, RunRow } from "../../api/types";
import { Badge, MitreChips, SeverityBadge, StatusBadge } from "../../components/Badge";
import type { Column } from "../../components/DataTable";
import { Text } from "../../components/Text";
import { dash, formatDuration, formatTime, severityRank } from "../../lib/format";

const time = <R extends RunRow>(id: "t0" | "t1" | "t2" | "t3" | "t4", header: string, help: string): Column<R> => ({
  id,
  header,
  accessor: (r) => r[id] ?? "",
  kind: "date",
  width: "11.5rem",
  cell: (r) => <Text value={r[id] ? formatTime(r[id]) : ""} />,
  help,
});

/** Every field of a response run, one column each. The Columns menu hides and shows them. */
export function runColumns<R extends RunRow>(): Column<R>[] {
  return [
    { id: "run_id", header: "Run", accessor: (r) => r.run_id, width: "11rem", cell: (r) => <Text value={r.run_id} mono /> },
    { id: "rule_id", header: "Rule", accessor: (r) => r.rule_id, kind: "enum", cell: (r) => <strong>{r.rule_id}</strong> },
    { id: "title", header: "Title", accessor: (r) => r.title, width: "16rem", cell: (r) => <Text value={r.title} /> },
    {
      id: "severity",
      header: "Severity",
      accessor: (r) => r.severity,
      kind: "enum",
      cell: (r) => <SeverityBadge value={r.severity} />,
      sortValue: (r) => severityRank(r.severity),
    },
    { id: "resource", header: "Resource", accessor: (r) => r.resource, width: "14rem", cell: (r) => <Text value={r.resource} mono /> },
    { id: "action", header: "Action", accessor: (r) => r.action, kind: "enum", cell: (r) => <Text value={r.action} mono /> },
    {
      id: "mode",
      header: "Mode",
      accessor: (r) => r.mode,
      kind: "enum",
      cell: (r) => <StatusBadge value={r.mode} />,
      help: "What the rule asks for: auto changes the account, human waits for approval, record only notes it.",
    },
    {
      id: "status",
      header: "Status",
      accessor: (r) => r.status,
      kind: "enum",
      cell: (r) => <StatusBadge value={r.status} />,
      help: "The state now. A click on Approve, Deny or Undo in this session replaces the file's status.",
    },
    { id: "file_status", header: "Status in file", accessor: (r) => r.file_status, kind: "enum", hidden: true, cell: (r) => <StatusBadge value={r.file_status} /> },
    { id: "delivery", header: "Delivery", accessor: (r) => r.delivery, kind: "enum", cell: (r) => <StatusBadge value={r.delivery} /> },
    time("t0", "t0 event", "When the API call happened (CloudTrail event time)."),
    time("t1", "t1 received", "When the response plane received it."),
    time("t2", "t2 alerted", "When the alert was recorded. MTTD is t0 to t2."),
    time("t3", "t3 acted", "When the action returned."),
    time("t4", "t4 verified", "When the check after the action passed. MTTR is t0 to t4."),
    {
      id: "mttd_s",
      header: "MTTD",
      accessor: (r) => r.mttd_s,
      kind: "number",
      align: "right",
      cell: (r) => formatDuration(r.mttd_s),
      exportValue: (r) => r.mttd_s,
      help: "Mean time to detect for this run, t2 - t0.",
    },
    {
      id: "mttr_s",
      header: "MTTR",
      accessor: (r) => r.mttr_s,
      kind: "number",
      align: "right",
      cell: (r) => formatDuration(r.mttr_s),
      exportValue: (r) => r.mttr_s,
      help: "Mean time to respond for this run, t4 - t0. Empty when the run never reached t4.",
    },
    {
      id: "has_undo",
      header: "Undo record",
      accessor: (r) => r.has_undo,
      kind: "enum",
      cell: (r) => (r.has_undo ? <Badge tone="ok">present</Badge> : <span className="text-empty">{dash}</span>),
    },
    {
      id: "has_patch",
      header: "Patch",
      accessor: (r) => r.has_patch,
      kind: "enum",
      cell: (r) => (r.has_patch ? <Badge tone="note">present</Badge> : <span className="text-empty">{dash}</span>),
    },
    { id: "patch_id", header: "Patch id", accessor: (r) => r.patch_id, hidden: true, cell: (r) => <Text value={r.patch_id} mono /> },
    { id: "undo_patch_id", header: "Undo patch id", accessor: (r) => r.undo_patch_id, hidden: true, cell: (r) => <Text value={r.undo_patch_id} mono /> },
    { id: "detail", header: "Detail", accessor: (r) => r.detail, width: "18rem", cell: (r) => <Text value={r.detail} /> },
    {
      id: "techniques",
      header: "ATT&CK",
      accessor: (r) => r.techniques.map((t) => t.id).join(" "),
      cell: (r) => <MitreChips techniques={r.techniques} />,
      help: "The techniques of the rule that started this run.",
    },
    {
      id: "steps",
      header: "Interval seconds",
      accessor: (r) =>
        Object.entries(r.steps)
          .map(([name, seconds]) => `${name} ${seconds}`)
          .join(", "),
      hidden: true,
      cell: (r) => (
        <Text
          value={Object.entries(r.steps)
            .map(([name, seconds]) => `${name} ${seconds} s`)
            .join(", ")}
        />
      ),
    },
  ];
}

/** What the Auto-response page adds to a run. */
export function derivedColumns(): Column<RunFull>[] {
  return [
    { id: "declared_mode", header: "Declared mode", accessor: (r) => r.declared_mode, kind: "enum", cell: (r) => <StatusBadge value={r.declared_mode} /> },
    {
      id: "effective_route",
      header: "Route taken",
      accessor: (r) => r.effective_route,
      kind: "enum",
      cell: (r) => <StatusBadge value={r.effective_route} />,
      help: "What the plane did with the run, from the rule's mode and the safeguards. Worked out from the run's times and status.",
    },
    { id: "lambda", header: "Lambda", accessor: (r) => r.lambda ?? "", kind: "enum", cell: (r) => <Text value={r.lambda} mono empty="none (record only)" /> },
    { id: "operation", header: "Operation", accessor: (r) => r.operation ?? "", cell: (r) => <Text value={r.operation} mono /> },
    {
      id: "state_path",
      header: "State path (inferred)",
      accessor: (r) => r.state_path.join(" > "),
      width: "20rem",
      cell: (r) => <Text value={r.state_path.join(" > ")} mono />,
      help: "Worked out from the run's status and times. The file does not record each state.",
    },
    { id: "verified", header: "Verified", accessor: (r) => r.verification.checked, kind: "enum", cell: (r) => (r.verification.checked ? <Badge tone="ok">passed</Badge> : <Badge tone="muted">not verified</Badge>) },
  ];
}
