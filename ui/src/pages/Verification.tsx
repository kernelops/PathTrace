import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useVerification } from "../api/hooks";
import type { BundleSummary, PatchOp, Verification as VerificationData, VerificationCheck } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, BoolBadge, type Tone } from "../components/Badge";
import { Code } from "../components/Code";
import { DataTable, type Column } from "../components/DataTable";
import { Drawer, Field, FieldList } from "../components/Drawer";
import { Icon } from "../components/Icon";
import { JsonTree } from "../components/JsonTree";
import { Async, Card, EmptyState, ErrorNote, Loading, Metric, MetricGrid, PageHeader } from "../components/layout";
import { Text } from "../components/Text";
import { GraphView } from "../graph/GraphView";
import { asText, dash, formatNumber, formatScore } from "../lib/format";
import { usePathChoice } from "../lib/usePathChoice";

const CHECK_TONES: Record<string, Tone> = { pass: "ok", fail: "err", skipped: "muted", "not run": "muted" };

function CheckCard({ check }: { check: VerificationCheck }) {
  return (
    <li className={`check-card check-${check.status.replace(" ", "-")}`} data-check={check.id} data-status={check.status}>
      <div className="check-head">
        <strong className="check-id">{check.id}</strong>
        <Badge tone={CHECK_TONES[check.status] ?? "muted"}>{check.status}</Badge>
        <Badge tone={check.required ? "note" : "muted"}>{check.required ? "required" : "optional"}</Badge>
      </div>
      <h3 className="check-name">
        <Text value={check.name} />
      </h3>
      <p className="check-reason">
        <Text value={check.reason} />
      </p>
    </li>
  );
}

function opColumns(ops: PatchOp[]): Column<PatchOp>[] {
  const keys = [...new Set(ops.flatMap((op) => Object.keys(op)))].filter((key) => key !== "op");
  return [
    { id: "n", header: "#", accessor: (op) => ops.indexOf(op) + 1, kind: "number", align: "right" },
    { id: "op", header: "Operation", accessor: (op) => op.op, kind: "enum", cell: (op) => <Text value={op.op} mono /> },
    ...keys.map<Column<PatchOp>>((key) => ({
      id: `k:${key}`,
      header: key,
      accessor: (op) => asText(op[key]),
      cell: (op) => <Text value={op[key]} mono />,
    })),
  ];
}

function bundleColumns(patchId: string | null): Column<BundleSummary>[] {
  const part = (bundle: BundleSummary, key: "manifest" | "patch" | "verdict" | "diff" | "transcript") => bundle[key] !== null && bundle[key] !== undefined;
  return [
    { id: "folder", header: "Folder", accessor: (b) => b.folder, cell: (b) => <Text value={b.folder} mono /> },
    { id: "this", header: "For this fix", accessor: (b) => b.folder === patchId, kind: "enum", cell: (b) => <BoolBadge value={b.folder === patchId} yes="this fix" no="no" /> },
    { id: "manifest", header: "Manifest", accessor: (b) => part(b, "manifest"), kind: "enum", cell: (b) => <BoolBadge value={part(b, "manifest")} yes="present" no="missing" /> },
    { id: "patch", header: "Patch", accessor: (b) => part(b, "patch"), kind: "enum", cell: (b) => <BoolBadge value={part(b, "patch")} yes="present" no="missing" /> },
    { id: "verdict", header: "Verdict", accessor: (b) => part(b, "verdict"), kind: "enum", cell: (b) => <BoolBadge value={part(b, "verdict")} yes="present" no="missing" /> },
    { id: "diff", header: "Diff", accessor: (b) => part(b, "diff"), kind: "enum", cell: (b) => <BoolBadge value={part(b, "diff")} yes="present" no="missing" /> },
    { id: "transcript", header: "Transcript", accessor: (b) => part(b, "transcript"), kind: "enum", cell: (b) => <BoolBadge value={part(b, "transcript")} yes="present" no="missing" /> },
  ];
}

function DiffList({ id, title, items, link }: { id: string; title: string; items: string[]; link?: (item: string) => string }) {
  return (
    <section data-diff={id} data-count={items.length}>
      <h3>
        {title} ({items.length})
      </h3>
      {items.length === 0 ? (
        <p className="muted">None.</p>
      ) : (
        <ul className="plain-list">
          {items.map((item) => (
            <li key={item}>{link ? <Link to={link(item)}><Text value={item} mono /></Link> : <Text value={item} mono />}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Body({ data }: { data: VerificationData }) {
  const { link } = useScan();
  const [bundle, setBundle] = useState<BundleSummary | null>(null);
  const ops = data.patch_ops;
  const opTable = useMemo(() => opColumns(ops), [ops]);
  const bundles = useMemo(() => bundleColumns(data.patch?.patch_id ?? null), [data.patch]);
  const s = data.summary;
  const downloadUrl = `/api/scans/${encodeURIComponent(data.scan)}/paths/${encodeURIComponent(data.path_id)}/bundle.zip`;
  const pathLink = (id: string) => link(`/paths/${encodeURIComponent(id)}`);
  return (
    <>
      <MetricGrid>
        <Metric id="verified" label="Fix verified" value={s.verified ? "yes" : "no"} tone={s.verified ? "ok" : "critical"} text sub={s.verified ? "V0 to V4 pass" : "a required check failed"} />
        <Metric id="checks" label="Checks passed" value={`${s.checks_passed} of ${s.checks_total}`} tone={s.checks_failed > 0 ? "critical" : undefined} sub={`${s.checks_failed} failed`} />
        <Metric id="replay" label="Replay allowed" value={s.replay_allowed} sub="normal actions still allowed" hint="How many recorded normal actions the patched account still allows (V3)." />
        <Metric id="candidates" label="Candidates tried" value={formatNumber(s.candidates_tried)} sub="patches the search checked" />
        <Metric id="complete" label="Complete" value={s.complete ? "yes" : "no"} text sub={s.complete ? "no route to the target remains" : "another route to the target remains"} tone={s.complete ? "ok" : "warn"} />
        <Metric id="removed" label="Edges removed" value={formatNumber(s.edges_removed)} sub={`from this path (score ${formatScore(data.path_score)})`} />
      </MetricGrid>
      {data.offline_note && (
        <div className="banner banner-info" role="note" data-banner="offline">
          <Icon name="info" />
          <div>
            <strong>Some checks did not run offline.</strong>
            <p>
              <Text value={data.offline_note} />
            </p>
          </div>
        </div>
      )}
      <Card title="The seven checks" subtitle="V0 to V4 are required. V5 and V6 need a policy linter or the live lab, so they may be skipped offline.">
        <ul className="check-grid" data-list="checks">
          {data.checks.map((check) => (
            <CheckCard key={check.id} check={check} />
          ))}
        </ul>
      </Card>
      {data.before && data.after ? (
        <>
          <Card title="Before the fix" subtitle="The path as it is: the red edges are the cheapest cut.">
            <GraphView
              key={`before|${data.scan}|${data.path_id}`}
              id="before"
              label="The path before the fix"
              nodes={data.before.nodes}
              edges={data.before.edges}
              dataKey={`before|${data.scan}|${data.path_id}`}
              height={380}
              compact
            />
          </Card>
          <Card title="After the fix" subtitle={`With the patch applied. ${data.removed_edges.length} removed ${data.removed_edges.length === 1 ? "edge is" : "edges are"} drawn dashed.`}>
            <GraphView
              key={`after|${data.scan}|${data.path_id}`}
              id="after"
              label="The path after the fix"
              nodes={data.after.nodes}
              edges={data.after.edges}
              dataKey={`after|${data.scan}|${data.path_id}`}
              height={380}
              compact
            />
          </Card>
        </>
      ) : (
        <EmptyState title="No graph to draw for this path" />
      )}
      <Card title="The patch" subtitle={data.patch ? <>Proposed by the <strong>{data.patch.generator}</strong> generator</> : "No patch passed the checks"}>
        {data.patch ? (
          <div className="stack" data-panel="patch">
            <FieldList>
              <Field label="Patch id"><Text value={data.patch.patch_id} mono /></Field>
              <Field label="Target path"><Link to={pathLink(data.patch.target_path)}><Text value={data.patch.target_path} mono /></Link></Field>
              <Field label="Generator"><Text value={data.patch.generator} /></Field>
              <Field label="Rationale"><Text value={data.patch.rationale} /></Field>
            </FieldList>
            <DataTable id="patch-ops" label="Patch operations" rows={ops} rowKey={(_op, index) => String(index)} columns={opTable} pageSize={10} exportName={`${data.patch.patch_id}-operations`} />
            <details className="json-details">
              <summary>The patch as JSON</summary>
              <Code text={JSON.stringify(data.patch, null, 2)} label="Copy JSON" />
            </details>
          </div>
        ) : (
          <EmptyState title="No verified patch">The search found no change that passes the required checks for this path.</EmptyState>
        )}
      </Card>
      <section className="grid-2" aria-label="Diff and candidates">
        <Card title="What the patch changes" subtitle="The whole account, before and after the patch">
          {data.diff ? (
            <div className="stack" data-panel="diff">
              <DiffList id="paths_removed" title="Paths removed" items={data.diff.paths_removed} link={pathLink} />
              <DiffList id="paths_added" title="New paths" items={data.diff.paths_added} link={pathLink} />
              <DiffList id="paths_changed" title="Paths whose score changed" items={data.diff.paths_changed} link={pathLink} />
              <DiffList id="edges_removed" title="Edges removed" items={data.diff.edges_removed} />
              <DiffList id="edges_added" title="Edges added" items={data.diff.edges_added} />
            </div>
          ) : (
            <EmptyState title="No diff">There was no patched graph to compare.</EmptyState>
          )}
        </Card>
        <Card title="Candidates tried" subtitle="Each patch the search proposed, and whether it passed">
          <DataTable
            id="tried"
            label="Candidates tried"
            rows={data.tried}
            rowKey={(row, index) => `${row.patch_id}-${index}`}
            pageSize={10}
            emptyText="No candidate was tried."
            columns={[
              { id: "patch_id", header: "Patch", accessor: (r) => r.patch_id, cell: (r) => <Text value={r.patch_id} mono /> },
              { id: "passed", header: "Passed", accessor: (r) => r.passed, kind: "enum", cell: (r) => <Badge tone={r.passed ? "ok" : "err"}>{r.passed ? "passed" : "failed"}</Badge> },
              { id: "feedback", header: "Feedback", accessor: (r) => r.feedback, width: "18rem", cell: (r) => <Text value={r.feedback} empty="no feedback" /> },
            ]}
          />
        </Card>
      </section>
      {data.warnings.length > 0 && (
        <Card title="Warnings" className="card-warn">
          <ul className="plain-list" data-list="warnings">
            {data.warnings.map((warning) => (
              <li key={warning}>
                <Text value={warning} />
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card
        title="Evidence bundle"
        subtitle="The patch, the verdict, the diff and a manifest with hashes, as one zip"
        actions={
          data.patch && data.verified ? (
            <a className="btn btn-primary" href={downloadUrl} download data-action="download-bundle">
              <Icon name="download" size={16} />
              Download bundle (.zip)
            </a>
          ) : undefined
        }
      >
        {!data.verified && <p className="muted">There is no bundle to download until a patch passes the required checks.</p>}
        <DataTable
          id="bundles"
          label="Evidence bundles in this workspace"
          rows={data.bundles}
          rowKey={(row) => row.folder}
          columns={bundles}
          pageSize={10}
          onRowClick={setBundle}
          emptyText="This workspace has no saved evidence bundle yet. Run pathtrace fix to write one."
        />
      </Card>
      <Drawer open={bundle !== null} onClose={() => setBundle(null)} wide title={bundle ? <Text value={bundle.folder} mono /> : ""} subtitle="Contents of the saved bundle">
        {bundle && (
          <div className="stack" data-drawer-body="bundle">
            {(["manifest", "patch", "verdict", "diff"] as const).map((key) => (
              <section key={key}>
                <h3>{key}</h3>
                {bundle[key] ? <JsonTree value={bundle[key]} defaultDepth={1} /> : <p className="muted">{dash} missing</p>}
              </section>
            ))}
          </div>
        )}
      </Drawer>
    </>
  );
}

export function Verification() {
  const choice = usePathChoice();
  const data = useVerification(choice.scan, choice.pathId);
  return (
    <>
      <PageHeader
        title="Verification"
        subtitle={
          choice.row ? (
            <>Does the proposed fix for <Text value={choice.row.route} mono /> hold up? Seven checks, and the path before and after.</>
          ) : (
            "Does the proposed fix hold up? Seven checks, and the path before and after."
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
        <EmptyState title="This scan has no attack paths">Verification is shown for one attack path at a time.</EmptyState>
      ) : (
        <Async state={data} what="the verification">
          {(answer) => <Body data={answer} />}
        </Async>
      )}
    </>
  );
}
