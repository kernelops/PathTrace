import { Link } from "react-router";
import type { GraphEdgeItem, GraphNodeItem, PathSummary } from "../api/types";
import { useScan } from "../app/ScanContext";
import { Badge, MitreChips } from "../components/Badge";
import { Field, FieldList } from "../components/Drawer";
import { JsonTree } from "../components/JsonTree";
import { Text } from "../components/Text";
import { dash, formatBytes } from "../lib/format";
import { edgeKey, techniquesOfNode, type Selection } from "./model";

export type PathOption = Pick<PathSummary, "id" | "label" | "score" | "band">;

function isPlain(value: unknown): value is string | number | boolean | null {
  return value === null || ["string", "number", "boolean"].includes(typeof value);
}

/** Every key of an attribute object with its value: text for a plain value, a JSON tree for a list or object. */
export function AttrTable({ attrs, label }: { attrs: Record<string, unknown>; label: string }) {
  const keys = Object.keys(attrs);
  if (keys.length === 0) return <p className="muted">No attributes.</p>;
  return (
    <table className="attr-table" aria-label={label} data-attr-table={label}>
      <tbody>
        {keys.map((key) => {
          const value = attrs[key];
          return (
            <tr key={key} data-attr={key}>
              <th scope="row">
                <Text value={key} mono />
              </th>
              <td>
                {isPlain(value) ? (
                  <Text value={value === null ? "null" : value} mono />
                ) : (
                  <JsonTree value={value} defaultDepth={0} />
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** The evidence JSON of a node or edge, or the cut-off preview when it was too big to send whole. */
export function EvidenceBlock({
  evidence,
  truncated,
  preview,
  bytes,
}: {
  evidence: unknown;
  truncated: boolean;
  preview?: string;
  bytes: number;
}) {
  if (truncated) {
    return (
      <>
        <p className="muted">Larger than the server sends in full ({formatBytes(bytes)}). First part:</p>
        <pre className="evidence-preview">
          <Text value={preview ?? ""} mono />
        </pre>
      </>
    );
  }
  if (evidence === null || evidence === undefined) return <p className="muted">No evidence recorded.</p>;
  return <JsonTree value={evidence} defaultDepth={1} />;
}

function PathLinks({ ids, options }: { ids: string[]; options: Map<string, PathOption> }) {
  const { link } = useScan();
  if (ids.length === 0) return <span className="muted">Not on any attack path.</span>;
  return (
    <ul className="plain-list" data-list="paths">
      {ids.map((id) => (
        <li key={id}>
          <Link to={link(`/paths/${encodeURIComponent(id)}`)} data-path-link={id}>
            <Text value={options.get(id)?.label ?? id} />
          </Link>
        </li>
      ))}
    </ul>
  );
}

function StatusLabel({ status }: { status: string }) {
  const tone = status === "cut" ? "critical" : status === "conditional" ? "warn" : status === "removed" ? "muted" : "info";
  const words: Record<string, string> = {
    cut: "cut by the cheapest fix",
    conditional: "conditional",
    removed: "removed by the patch",
    normal: "normal",
  };
  return <Badge tone={tone}>{words[status] ?? status}</Badge>;
}

function NodeDetail({
  node,
  edges,
  options,
  onSelect,
}: {
  node: GraphNodeItem;
  edges: GraphEdgeItem[];
  options: Map<string, PathOption>;
  onSelect: (selection: Selection) => void;
}) {
  const techniques = techniquesOfNode(node.id, edges);
  const touching = edges.filter((edge) => edge.src === node.id || edge.dst === node.id);
  return (
    <div className="stack" data-detail="node">
      <FieldList>
        <Field label="Name">
          <Text value={node.label} mono />
        </Field>
        <Field label="Id">
          <Text value={node.id} mono />
        </Field>
        <Field label="Type">
          <Text value={node.type} />
        </Field>
        <Field label="Kind">
          <Text value={node.kind} />
        </Field>
        <Field label="Role in the paths">
          <Text value={node.role} />
        </Field>
        <Field label="ARN">
          <Text value={node.arn} mono />
        </Field>
        <Field label="Sensitivity">
          <Text value={node.sensitivity} />
        </Field>
        <Field label="Paths through it">{node.path_ids.length}</Field>
        <Field label="Edges in / out">
          {node.in_degree !== undefined || node.out_degree !== undefined
            ? `${node.in_degree ?? dash} in, ${node.out_degree ?? dash} out (whole account)`
            : `${touching.filter((e) => e.dst === node.id).length} in, ${touching.filter((e) => e.src === node.id).length} out (drawn)`}
        </Field>
        <Field label="Lab answer-key tag (read-only)">
          <Text value={node.planted_tags.join(", ")} mono />
        </Field>
      </FieldList>
      <section>
        <h3>Attributes</h3>
        <AttrTable attrs={node.attrs} label="Node attributes" />
      </section>
      <section>
        <h3>Evidence</h3>
        <EvidenceBlock
          evidence={node.evidence}
          truncated={node.evidence_truncated}
          preview={node.evidence_preview}
          bytes={node.evidence_bytes}
        />
      </section>
      <section>
        <h3>ATT&amp;CK techniques on its edges ({techniques.length})</h3>
        <MitreChips techniques={techniques} empty="None mapped." />
      </section>
      <section>
        <h3>Attack paths ({node.path_ids.length})</h3>
        <PathLinks ids={node.path_ids} options={options} />
      </section>
      <section>
        <h3>Edges at this node ({touching.length})</h3>
        <ul className="plain-list" data-list="edges">
          {touching.slice(0, 40).map((edge) => (
            <li key={edgeKey(edge)}>
              <button type="button" className="link-button" onClick={() => onSelect({ kind: "edge", id: edgeKey(edge) })}>
                <Text value={`${edge.src === node.id ? "to" : "from"} ${edge.src === node.id ? edge.dst : edge.src}: ${edge.label}`} mono />
              </button>
            </li>
          ))}
          {touching.length > 40 && <li className="muted">and {touching.length - 40} more</li>}
        </ul>
      </section>
    </div>
  );
}

function EdgeDetail({
  edge,
  options,
  onSelect,
}: {
  edge: GraphEdgeItem;
  options: Map<string, PathOption>;
  onSelect: (selection: Selection) => void;
}) {
  return (
    <div className="stack" data-detail="edge">
      <FieldList>
        <Field label="Edge">
          <Text value={edge.label} mono />
        </Field>
        <Field label="Id">
          <Text value={edgeKey(edge)} mono />
        </Field>
        <Field label="Type">
          <Text value={edge.type} />
        </Field>
        <Field label="Key">
          <Text value={edge.key} mono />
        </Field>
        <Field label="From">
          <button type="button" className="link-button" onClick={() => onSelect({ kind: "node", id: edge.src })}>
            <Text value={edge.src} mono />
          </button>
        </Field>
        <Field label="To">
          <button type="button" className="link-button" onClick={() => onSelect({ kind: "node", id: edge.dst })}>
            <Text value={edge.dst} mono />
          </button>
        </Field>
        <Field label="Status">
          <StatusLabel status={edge.status} />
        </Field>
        <Field label="Conditional">{edge.conditional ? "yes: it needs a condition to hold" : "no"}</Field>
        <Field label="Fix">
          <Text value={edge.fix} mono />
        </Field>
        <Field label="Fix cost">{edge.fix_cost ?? dash}</Field>
        <Field label="Paths through it">{edge.path_ids.length}</Field>
        <Field label="Lab answer-key tag (read-only)">
          <Text value={edge.planted_tags.join(", ")} mono />
        </Field>
      </FieldList>
      <section>
        <h3>Attributes</h3>
        <AttrTable attrs={edge.attrs} label="Edge attributes" />
      </section>
      <section>
        <h3>Evidence</h3>
        <EvidenceBlock
          evidence={edge.evidence}
          truncated={edge.evidence_truncated}
          preview={edge.evidence_preview}
          bytes={edge.evidence_bytes}
        />
      </section>
      {edge.provenance && (
        <section>
          <h3>Provenance</h3>
          <AttrTable attrs={edge.provenance} label="Edge provenance" />
        </section>
      )}
      <section>
        <h3>ATT&amp;CK techniques ({edge.techniques.length})</h3>
        <MitreChips techniques={edge.techniques} empty="None mapped." />
        <ul className="technique-list">
          {edge.techniques.map((technique) => (
            <li key={technique.id}>
              <div className="technique-head">
                <Text value={`${technique.id} ${technique.name}`} />
                {technique.assumption ? <Badge tone="warn">assumption</Badge> : <Badge tone="ok">{technique.source}</Badge>}
              </div>
              <p>
                <Text value={technique.assumption && technique.reason ? technique.reason : technique.basis} />
              </p>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h3>Attack paths ({edge.path_ids.length})</h3>
        <PathLinks ids={edge.path_ids} options={options} />
      </section>
    </div>
  );
}

/** The side panel: every attribute of the node or edge that was clicked. */
export function DetailPanel({
  selection,
  nodes,
  edges,
  options,
  onSelect,
  onClose,
}: {
  selection: Selection | null;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  options: Map<string, PathOption>;
  onSelect: (selection: Selection | null) => void;
  onClose: () => void;
}) {
  const node = selection?.kind === "node" ? nodes.find((item) => item.id === selection.id) : undefined;
  const edge = selection?.kind === "edge" ? edges.find((item) => edgeKey(item) === selection.id) : undefined;
  return (
    <aside
      className="graph-detail"
      aria-label="Details of the selected node or edge"
      data-panel="graph-detail"
      data-selected-kind={selection?.kind ?? "none"}
      data-selected-id={selection?.id ?? ""}
    >
      <header className="graph-detail-head">
        <h3>{node ? "Node" : edge ? "Edge" : "Details"}</h3>
        {selection && (
          <button type="button" className="btn btn-small" onClick={onClose}>
            Clear selection
          </button>
        )}
      </header>
      {!node && !edge && (
        <p className="muted">
          Click a node or an edge to see every attribute, its evidence and the paths that use it. Clicking also
          marks the paths through it.
        </p>
      )}
      {node && <NodeDetail node={node} edges={edges} options={options} onSelect={onSelect} />}
      {edge && <EdgeDetail edge={edge} options={options} onSelect={onSelect} />}
    </aside>
  );
}
