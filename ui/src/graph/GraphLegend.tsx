import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { titleCase } from "../lib/format";
import { kindVar } from "./GraphCanvas";
import { countBy } from "./model";

const EDGE_STYLES = [
  { status: "normal", label: "Edge on a path" },
  { status: "cut", label: "Cut by the cheapest fix" },
  { status: "conditional", label: "Conditional (needs a condition to hold)" },
  { status: "removed", label: "Removed by the patch" },
] as const;

/** What the colours, lines and badges mean. Only entries that appear in this graph are listed. */
export function GraphLegend({ nodes, edges }: { nodes: GraphNodeItem[]; edges: GraphEdgeItem[] }) {
  const kinds = Object.entries(countBy(nodes, (node) => node.kind)).sort((a, b) => b[1] - a[1]);
  const statuses = new Set(edges.map((edge) => edge.status));
  return (
    <div className="graph-legend" data-legend-bar="graph" aria-label="Graph legend">
      <ul className="legend" aria-label="Node kinds">
        {kinds.map(([kind, count]) => (
          <li key={kind} data-legend={`kind-${kind}`}>
            <span className="legend-btn">
              <span className="swatch" style={{ background: kindVar(kind) }} aria-hidden="true" />
              <span className="legend-label">{titleCase(kind)}</span>
              <span className="legend-count">{count}</span>
            </span>
          </li>
        ))}
      </ul>
      <ul className="legend" aria-label="Edge styles">
        {EDGE_STYLES.filter((style) => statuses.has(style.status)).map((style) => (
          <li key={style.status} data-legend={`edge-${style.status}`}>
            <span className="legend-btn">
              <svg width="30" height="10" aria-hidden="true" focusable="false">
                <line className={`pt-legend-line pt-legend-${style.status}`} x1="1" y1="5" x2="29" y2="5" />
              </svg>
              <span className="legend-label">{style.label}</span>
            </span>
          </li>
        ))}
      </ul>
      <p className="graph-legend-note">
        Badges on a node: <strong>entry</strong> or <strong>target</strong> of a path, the number of paths through
        it, and the number of ATT&amp;CK techniques on its edges.
      </p>
    </div>
  );
}
