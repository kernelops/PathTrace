import { ReactFlowProvider } from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { DetailPanel, type PathOption } from "./DetailPanel";
import { GraphCanvas, RENDER_ALL_NODES } from "./GraphCanvas";
import { GraphLegend } from "./GraphLegend";
import { GraphTip, type HoverState } from "./GraphTip";
import { GraphToolbar } from "./GraphToolbar";
import { layoutGraph, type LayoutResult } from "./layout";
import {
  NO_FILTERS,
  edgeKey,
  highlightForPath,
  highlightForSelection,
  layoutSet,
  visibleSet,
  type GraphFilters,
  type Highlight,
  type Selection,
} from "./model";
import { allTarget, pathTarget } from "./viewport";

export interface GraphViewProps {
  /** Names this graph in the page (data-graph-id), for example "merged" or "before". */
  id: string;
  label: string;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  /** The attack paths the picker offers and the detail panel links to. */
  paths?: PathOption[];
  /** Changes when the data is another scan or path: the view starts again and fits. */
  dataKey: string;
  height?: number;
  /** Fewer controls, for a small picture such as one path. */
  compact?: boolean;
  /** Edge types switched off at the start. */
  initialTypesOff?: string[];
  /** Offer the "neighbourhood of the selected node" focus. */
  focusable?: boolean;
  minimap?: boolean;
}

/** Edge labels are drawn by default up to this many edges; beyond it they crowd the picture. */
const LABELS_DEFAULT_MAX = 150;
const LABELS_RESERVE_MAX = 400;

/** Pixels the lines under a node's name need: its type and role, then the "3 paths · 2 ATT&CK" line. */
function metaWidth(node: GraphNodeItem, techniques: number): { width: number; counts: boolean } {
  const paths = node.paths ?? node.path_ids.length;
  const typeLine = node.type.length * 6.6 + (node.role ? node.role.length * 6.4 + 24 : 0);
  const parts = [paths > 0 ? `${paths} paths` : "", techniques > 0 ? `${techniques} ATT&CK` : ""].filter(Boolean);
  const countsLine = parts.join(" \u00b7 ").length * 6.4;
  return { width: Math.max(typeLine, countsLine), counts: parts.length > 0 };
}

export function GraphView({
  id,
  label,
  nodes,
  edges,
  paths = [],
  dataKey,
  height = 640,
  compact = false,
  initialTypesOff = [],
  focusable = false,
  minimap = true,
}: GraphViewProps) {
  const initialFilters = useMemo<GraphFilters>(
    () => ({ ...NO_FILTERS, typesOff: new Set(initialTypesOff) }),
    // The starting point is fixed when the view is created; `dataKey` makes a new view.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [dataKey],
  );
  const [filters, setFilters] = useState<GraphFilters>(initialFilters);
  const [selection, setSelection] = useState<Selection | null>(null);
  const [pickedPath, setPickedPath] = useState("");
  const [hops, setHops] = useState(1);
  const [hover, setHover] = useState<HoverState | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const stage = useRef<HTMLDivElement>(null);

  const layoutInput = useMemo(
    () => layoutSet(nodes, edges, filters),
    // Only the edge-type switches and the focus change what the layout is computed for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [nodes, edges, filters.typesOff, filters.focus],
  );
  const [labels, setLabels] = useState(() => layoutSet(nodes, edges, initialFilters).edges.length <= LABELS_DEFAULT_MAX);
  const reserveLabels = labels && layoutInput.edges.length <= LABELS_RESERVE_MAX;

  const techniqueCounts = useMemo(() => {
    const seen = new Map<string, Set<string>>();
    for (const edge of edges) {
      for (const end of [edge.src, edge.dst]) {
        const ids = seen.get(end) ?? new Set<string>();
        for (const technique of edge.techniques) ids.add(technique.id);
        seen.set(end, ids);
      }
    }
    return new Map([...seen].map(([node, ids]) => [node, ids.size]));
  }, [edges]);

  const layout = useMemo<LayoutResult>(
    () =>
      layoutGraph(
        layoutInput.nodes.map((node) => {
          const meta = metaWidth(node, techniqueCounts.get(node.id) ?? 0);
          return { id: node.id, label: node.label, metaWidth: meta.width, counts: meta.counts };
        }),
        layoutInput.edges.map((edge) => ({ id: edgeKey(edge), src: edge.src, dst: edge.dst, label: edge.label })),
        { labels: reserveLabels },
      ),
    [layoutInput, reserveLabels, techniqueCounts],
  );

  const visible = useMemo(() => visibleSet(layoutInput, filters), [layoutInput, filters]);
  const firstView = useMemo(() => pathTarget(layoutInput.nodes, layoutInput.edges, layout, reserveLabels), [layoutInput, layout, reserveLabels]);
  const wholeView = useMemo(() => allTarget(layout, reserveLabels), [layout, reserveLabels]);
  const options = useMemo(() => new Map(paths.map((option) => [option.id, option])), [paths]);

  const highlight = useMemo<Highlight | null>(() => {
    const everything = { nodes, edges };
    if (pickedPath) return highlightForPath(everything, pickedPath, options.get(pickedPath)?.label ?? pickedPath);
    return selection ? highlightForSelection(everything, selection) : null;
  }, [nodes, edges, pickedPath, selection, options]);

  const onHover = useCallback((raw: { kind: "node" | "edge"; id: string; x: number; y: number } | null) => {
    const box = stage.current?.getBoundingClientRect();
    setHover(raw && box ? { ...raw, x: raw.x - box.left, y: raw.y - box.top, width: box.width, height: box.height } : null);
  }, []);
  const patch = useCallback((change: Partial<GraphFilters>) => setFilters((previous) => ({ ...previous, ...change })), []);
  const select = useCallback((next: Selection | null) => {
    setSelection(next);
    if (next) setPickedPath("");
    setHover(null);
  }, []);

  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && setFullscreen(false);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [fullscreen]);

  const readable = useMemo(() => {
    const boxOf = (nodeId: string) => layout.nodes.get(nodeId);
    let box = selection?.kind === "node" ? boxOf(selection.id) : undefined;
    if (!box && selection?.kind === "edge") {
      const edge = edges.find((item) => edgeKey(item) === selection.id);
      box = edge ? boxOf(edge.src) : undefined;
    }
    if (!box) box = [...layout.nodes.values()].sort((a, b) => a.x - b.x || a.y - b.y)[0];
    return box ? { x: box.x + box.width / 2 + 120, y: box.y + box.height / 2 } : null;
  }, [layout, selection, edges]);

  const same = (a: ReadonlySet<string>, b: ReadonlySet<string>) => a.size === b.size && [...a].every((x) => b.has(x));
  const filtersActive =
    filters.query.trim() !== "" ||
    filters.kindsOff.size > 0 ||
    filters.onlyCut ||
    filters.focus !== null ||
    !same(filters.typesOff, initialFilters.typesOff);

  const canvasHeight = fullscreen ? Math.max(height, window.innerHeight - 190) : height;
  const fitKey = `${dataKey}|${layoutInput.nodes.length}|${layoutInput.edges.length}|${reserveLabels}|${fullscreen}`;

  return (
    <section
      className={`graph-view${fullscreen ? " graph-view-full" : ""}`}
      data-graph={id}
      data-fullscreen={fullscreen ? "true" : "false"}
    >
      <ReactFlowProvider>
        <GraphToolbar
          compact={compact}
          nodes={nodes}
          edges={edges}
          filters={filters}
          onFilters={patch}
          shown={{ nodes: visible.nodes.length, edges: visible.edges.length }}
          labels={labels}
          labelsAvailable={layoutInput.edges.length <= LABELS_RESERVE_MAX}
          onLabels={setLabels}
          pathOptions={paths}
          pickedPath={pickedPath}
          onPickPath={(next) => {
            setPickedPath(next);
            if (next) setSelection(null);
          }}
          canFocus={focusable}
          selectedNode={selection?.kind === "node" ? selection.id : null}
          hops={hops}
          onHops={setHops}
          fullscreen={fullscreen}
          onFullscreen={() => setFullscreen((value) => !value)}
          readable={readable}
          firstView={firstView}
          wholeView={wholeView}
          onReset={() => {
            setFilters(initialFilters);
            setPickedPath("");
          }}
          filtersActive={filtersActive}
        />
        <div className={`graph-main${selection ? " graph-main-split" : ""}`} style={{ "--graph-height": `${canvasHeight}px` } as CSSProperties}>
          <div
            className="graph-stage"
            ref={stage}
            role="group"
            aria-label={label}
            data-chart="graph"
            data-graph-id={id}
            data-nodes={visible.nodes.length}
            data-edges={visible.edges.length}
            data-total-nodes={nodes.length}
            data-total-edges={edges.length}
            data-render-all={visible.nodes.length <= RENDER_ALL_NODES ? "true" : "false"}
            data-highlight-reason={highlight?.reason ?? ""}
          >
            <GraphCanvas
              nodes={visible.nodes}
              edges={visible.edges}
              techniqueCounts={techniqueCounts}
              layout={layout}
              showLabels={reserveLabels}
              highlight={highlight}
              selection={selection}
              height={canvasHeight}
              fitKey={fitKey}
              firstView={firstView}
              minimap={minimap && !compact}
              onSelect={select}
              onHover={onHover}
            />
            {visible.nodes.length === 0 && (
              <div className="graph-empty" role="status">
                <strong>No nodes match.</strong> Clear the search or switch a node kind back on.
              </div>
            )}
            {highlight && (
              <div className="graph-highlight-note" role="status" data-graph-note="highlight">
                Marked: {highlight.reason}
                <button type="button" className="btn btn-small" onClick={() => { setSelection(null); setPickedPath(""); }}>
                  Clear
                </button>
              </div>
            )}
            <GraphTip hover={hover} nodes={nodes} edges={edges} />
          </div>
          {selection && (
            <DetailPanel
              selection={selection}
              nodes={nodes}
              edges={edges}
              options={options}
              onSelect={select}
              onClose={() => setSelection(null)}
            />
          )}
        </div>
        <GraphLegend nodes={nodes} edges={edges} />
      </ReactFlowProvider>
    </section>
  );
}
