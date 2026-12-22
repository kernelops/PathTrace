import { useReactFlow, useViewport } from "@xyflow/react";
import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { SearchBox, ToggleChips } from "../components/controls";
import { formatNumber, titleCase } from "../lib/format";
import type { PathOption } from "./DetailPanel";
import { kindVar } from "./GraphCanvas";
import { countBy, type GraphFilters } from "./model";
import { useShowTarget, type ViewTarget } from "./viewport";

export interface ToolbarProps {
  compact: boolean;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  filters: GraphFilters;
  onFilters: (patch: Partial<GraphFilters>) => void;
  shown: { nodes: number; edges: number };
  labels: boolean;
  /** False when there are too many edges to give each a label. */
  labelsAvailable: boolean;
  onLabels: (on: boolean) => void;
  pathOptions: PathOption[];
  pickedPath: string;
  onPickPath: (id: string) => void;
  /** Offer "focus on the selected node, N hops". */
  canFocus: boolean;
  selectedNode: string | null;
  hops: number;
  onHops: (hops: number) => void;
  fullscreen: boolean;
  onFullscreen: () => void;
  /** Where "100%" should centre: the selected node, else the first node. */
  readable: { x: number; y: number } | null;
  /** The first view (attack-path nodes, readable text) and the whole graph. */
  firstView: ViewTarget;
  wholeView: ViewTarget;
  onReset: () => void;
  filtersActive: boolean;
}

function toggle(set: ReadonlySet<string>, value: string): Set<string> {
  const next = new Set(set);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}

/** Search, filters, path highlight and the view buttons for one graph. */
export function GraphToolbar(props: ToolbarProps) {
  const { setCenter } = useReactFlow();
  const show = useShowTarget();
  const { zoom } = useViewport();
  const { filters, onFilters, nodes, edges, compact } = props;
  const kindCounts = countBy(nodes, (node) => node.kind);
  const typeCounts = countBy(edges, (edge) => edge.type);
  const cutCount = edges.filter((edge) => edge.status === "cut").length;
  const kindsOn = new Set(Object.keys(kindCounts).filter((kind) => !filters.kindsOff.has(kind)));
  const typesOn = new Set(Object.keys(typeCounts).filter((type) => !filters.typesOff.has(type)));
  return (
    <div className="graph-toolbar" data-graph-toolbar="true">
      {!compact && (
        <div className="graph-toolbar-row">
          <SearchBox
            value={filters.query}
            onChange={(query) => onFilters({ query })}
            label="Search nodes"
            placeholder="Search nodes by name, type or ARN"
          />
          <label className="check-inline" title="With a search, also show the nodes next to each match">
            <input
              type="checkbox"
              checked={filters.neighbours}
              onChange={(event) => onFilters({ neighbours: event.target.checked })}
            />
            Include neighbours
          </label>
          {props.pathOptions.length > 0 && (
            <label className="select-filter">
              <span>Highlight path</span>
              <select
                value={props.pickedPath}
                onChange={(event) => props.onPickPath(event.target.value)}
                aria-label="Highlight path"
                data-graph-control="path"
              >
                <option value="">None</option>
                {props.pathOptions.map((option) => (
                  <option key={option.id} value={option.id}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {cutCount > 0 && (
            <label className="check-inline" title="Show only the edges the cheapest fixes cut, and the nodes they touch">
              <input
                type="checkbox"
                checked={filters.onlyCut}
                onChange={(event) => onFilters({ onlyCut: event.target.checked })}
                data-graph-control="only-cut"
              />
              Only cut edges ({cutCount})
            </label>
          )}
          {props.canFocus && (
            <span className="graph-focus" data-graph-control="focus">
              <label className="select-filter">
                <span>Neighbourhood</span>
                <select
                  value={props.hops}
                  onChange={(event) => props.onHops(Number(event.target.value))}
                  aria-label="Hops around the selected node"
                >
                  {[1, 2, 3].map((hops) => (
                    <option key={hops} value={hops}>
                      {hops} {hops === 1 ? "hop" : "hops"}
                    </option>
                  ))}
                </select>
              </label>
              {filters.focus ? (
                <button type="button" className="btn btn-small" onClick={() => onFilters({ focus: null })} data-graph-action="unfocus">
                  Show whole graph
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-small"
                  disabled={!props.selectedNode}
                  title={props.selectedNode ? "Show only the nodes near the selected node" : "Select a node first"}
                  onClick={() => props.selectedNode && onFilters({ focus: { id: props.selectedNode, hops: props.hops } })}
                  data-graph-action="focus"
                >
                  Focus on selected node
                </button>
              )}
            </span>
          )}
        </div>
      )}
      {!compact && (
        <div className="graph-toolbar-row">
          <div data-chips="kind">
            <ToggleChips
              label="Node kinds"
              selected={kindsOn}
              onToggle={(kind) => onFilters({ kindsOff: toggle(filters.kindsOff, kind) })}
              options={Object.entries(kindCounts)
                .sort((a, b) => b[1] - a[1])
                .map(([kind, count]) => ({ value: kind, label: titleCase(kind), count, color: kindVar(kind) }))}
            />
          </div>
          <div data-chips="edge-type">
            <ToggleChips
              label="Edge types"
              selected={typesOn}
              onToggle={(type) => onFilters({ typesOff: toggle(filters.typesOff, type) })}
              options={Object.entries(typeCounts)
                .sort((a, b) => b[1] - a[1])
                .map(([type, count]) => ({ value: type, count }))}
            />
          </div>
        </div>
      )}
      <div className="graph-toolbar-row graph-toolbar-view">
        <button
          type="button"
          className="btn btn-small"
          title="Show the whole graph, however small the text gets"
          onClick={() => show(props.wholeView, 200)}
          data-graph-action="fit"
        >
          Fit all
        </button>
        <button
          type="button"
          className="btn btn-small"
          title="Back to the opening view: the nodes on attack paths, with text at least 9 px"
          onClick={() => show(props.firstView, 200)}
          data-graph-action="readable"
        >
          Readable view
        </button>
        <button
          type="button"
          className="btn btn-small"
          title="Zoom to normal size around the selected node"
          onClick={() => props.readable && void setCenter(props.readable.x, props.readable.y, { zoom: 1, duration: 200 })}
          data-graph-action="actual"
        >
          100%
        </button>
        <label className="check-inline" title={props.labelsAvailable ? undefined : "Too many edges to label: filter the edge types or focus on a node"}>
          <input
            type="checkbox"
            checked={props.labels && props.labelsAvailable}
            disabled={!props.labelsAvailable}
            onChange={(event) => props.onLabels(event.target.checked)}
            data-graph-control="labels"
          />
          Edge labels
        </label>
        <button type="button" className="btn btn-small" onClick={props.onFullscreen} aria-pressed={props.fullscreen} data-graph-action="fullscreen">
          {props.fullscreen ? "Exit full screen" : "Full screen"}
        </button>
        {props.filtersActive && (
          <button type="button" className="btn btn-small" onClick={props.onReset} data-graph-action="reset">
            Reset filters
          </button>
        )}
        <span className="toolbar-gap" />
        <span className="graph-readout" data-graph-readout="true" aria-live="polite">
          Showing <strong data-readout="nodes">{formatNumber(props.shown.nodes)}</strong> of {formatNumber(nodes.length)} nodes,{" "}
          <strong data-readout="edges">{formatNumber(props.shown.edges)}</strong> of {formatNumber(edges.length)} edges · zoom{" "}
          <span data-graph-zoom={zoom.toFixed(3)}>{Math.round(zoom * 100)}%</span>
        </span>
      </div>
      <p className="graph-help">Drag to move around. Hold Ctrl and scroll, or use the + and − buttons, to zoom. Click a node or an edge for details.</p>
    </div>
  );
}
