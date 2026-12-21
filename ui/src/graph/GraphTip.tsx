import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { Text } from "../components/Text";
import { dash } from "../lib/format";
import { edgeKey } from "./model";

export interface HoverState {
  kind: "node" | "edge";
  id: string;
  /** Mouse position inside the graph area, and that area's size. */
  x: number;
  y: number;
  width: number;
  height: number;
}

/** The small box that follows the pointer over a node or an edge. Text only, and it exists only while hovering. */
export function GraphTip({
  hover,
  nodes,
  edges,
}: {
  hover: HoverState | null;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
}) {
  if (!hover) return null;
  const node = hover.kind === "node" ? nodes.find((item) => item.id === hover.id) : undefined;
  const edge = hover.kind === "edge" ? edges.find((item) => edgeKey(item) === hover.id) : undefined;
  if (!node && !edge) return null;
  const left = Math.min(Math.max(8, hover.x + 14), Math.max(8, hover.width - 280));
  const top = Math.min(Math.max(8, hover.y + 16), Math.max(8, hover.height - 130));
  return (
    <div
      className="graph-tip"
      role="tooltip"
      data-graph-tip={hover.kind}
      style={{ left, top }}
    >
      {node && (
        <>
          <strong className="graph-tip-title">
            <Text value={node.label} mono />
          </strong>
          <span className="graph-tip-line">
            {node.type} · {node.kind}
            {node.role ? ` · ${node.role}` : ""}
          </span>
          <span className="graph-tip-line">
            {node.path_ids.length} attack {node.path_ids.length === 1 ? "path" : "paths"} through it
          </span>
          {node.sensitivity && <span className="graph-tip-line">Sensitivity: {node.sensitivity}</span>}
          <span className="graph-tip-hint">Click for every attribute</span>
        </>
      )}
      {edge && (
        <>
          <strong className="graph-tip-title">
            <Text value={edge.label} mono />
          </strong>
          <span className="graph-tip-line">
            <Text value={`${edge.src} → ${edge.dst}`} mono />
          </span>
          <span className="graph-tip-line">
            Status: {edge.status}
            {edge.conditional ? " · conditional" : ""}
          </span>
          <span className="graph-tip-line">
            Fix: {edge.fix || dash}
            {edge.fix_cost !== null ? ` (cost ${edge.fix_cost})` : ""}
          </span>
          <span className="graph-tip-line">
            {edge.path_ids.length} {edge.path_ids.length === 1 ? "path" : "paths"}
            {edge.techniques.length > 0 ? ` · ${edge.techniques.map((t) => t.id).join(", ")}` : ""}
          </span>
          <span className="graph-tip-hint">Click for every attribute</span>
        </>
      )}
    </div>
  );
}
