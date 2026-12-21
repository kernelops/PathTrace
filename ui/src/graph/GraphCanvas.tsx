import "@xyflow/react/dist/style.css";
import {
  Background,
  BackgroundVariant,
  Controls,
  EdgeLabelRenderer,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { memo, useEffect, useId, useMemo, type KeyboardEvent } from "react";
import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { routePath, type Box, type LayoutResult } from "./layout";
import { edgeKey, type Highlight, type Selection } from "./model";

export type ViewState = "normal" | "highlight" | "dim";

export interface NodeViewData extends Record<string, unknown> {
  item: GraphNodeItem;
  role: string;
  paths: number;
  techniques: number;
  state: ViewState;
  selected: boolean;
}
export interface EdgeViewData extends Record<string, unknown> {
  item: GraphEdgeItem;
  path: string;
  label: Box | null;
  showLabel: boolean;
  state: ViewState;
  selected: boolean;
  markerId: string;
  onPick: (id: string) => void;
}
type FlowNode = Node<NodeViewData, "pt">;
type FlowEdge = Edge<EdgeViewData, "pt">;

const KINDS = new Set(["entry", "identity", "role", "network", "compute", "data", "other"]);
export const kindVar = (kind: string): string => `var(--kind-${KINDS.has(kind) ? kind : "other"})`;

/** Nodes and edges above this count are drawn only while they are on screen; below it everything is drawn. */
export const RENDER_ALL_NODES = 400;
export const RENDER_ALL_EDGES = 1200;

/** One node: its kind colour as the fill, the name as text, and what it is and how many paths use it. */
const PtNode = memo(function PtNode({ data }: NodeProps<FlowNode>) {
  const { item, role, paths, techniques, state, selected } = data;
  return (
    <div
      className="pt-node"
      data-node={item.id}
      data-kind={item.kind}
      data-role={role || undefined}
      data-state={state}
      data-selected={selected ? "true" : "false"}
      data-paths={paths}
    >
      <Handle type="target" position={Position.Left} className="pt-handle" isConnectable={false} />
      <div className="pt-node-label">{item.label}</div>
      <div className="pt-node-meta">
        <span className="pt-node-type">{item.type}</span>
        {role && (
          <span className="pt-badge" data-badge="role">
            {role}
          </span>
        )}
      </div>
      {(paths > 0 || techniques > 0) && (
        <div className="pt-node-counts">
          {paths > 0 && (
            <span data-badge="paths" title="Attack paths through this node">
              {paths} {paths === 1 ? "path" : "paths"}
            </span>
          )}
          {paths > 0 && techniques > 0 && <span aria-hidden="true"> · </span>}
          {techniques > 0 && (
            <span data-badge="mitre" title="ATT&CK techniques on the edges at this node">
              {techniques} ATT&amp;CK
            </span>
          )}
        </div>
      )}
      <Handle type="source" position={Position.Right} className="pt-handle" isConnectable={false} />
    </div>
  );
});

/** One edge: a line along the route the layout found, an arrow, and its type and key as a label. */
const PtEdge = memo(function PtEdge({ id, data }: EdgeProps<FlowEdge>) {
  if (!data) return null;
  const { item, path, label, showLabel, state, selected, markerId, onPick } = data;
  return (
    <>
      <g
        className="pt-edge"
        data-edge={id}
        data-status={item.status}
        data-type={item.type}
        data-state={state}
        data-selected={selected ? "true" : "false"}
      >
        <path className="pt-edge-hit" d={path} fill="none" />
        <path className="pt-edge-line" d={path} fill="none" markerEnd={`url(#${markerId}-${item.status})`} />
      </g>
      {showLabel && label && (
        <EdgeLabelRenderer>
          <div
            className="pt-edge-label nodrag nopan"
            data-edge-label={id}
            data-status={item.status}
            data-state={state}
            data-selected={selected ? "true" : "false"}
            style={{ transform: `translate(${label.x}px, ${label.y}px)`, width: label.width, height: label.height }}
            onClick={(event) => {
              event.stopPropagation();
              onPick(id);
            }}
          >
            {item.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

const NODE_TYPES = { pt: PtNode };
const EDGE_TYPES = { pt: PtEdge };

export function Markers({ id }: { id: string }) {
  return (
    <svg className="pt-markers" width="0" height="0" aria-hidden="true" focusable="false">
      <defs>
        {(["normal", "cut", "conditional", "removed"] as const).map((status) => (
          <marker
            key={status}
            id={`${id}-${status}`}
            viewBox="0 0 12 12"
            refX="11"
            refY="6"
            markerWidth="11"
            markerHeight="11"
            markerUnits="userSpaceOnUse"
            orient="auto-start-reverse"
          >
            <path className={`pt-marker pt-marker-${status}`} d="M1,1.5 L11,6 L1,10.5 z" />
          </marker>
        ))}
      </defs>
    </svg>
  );
}

export interface GraphCanvasProps {
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  /** How many ATT&CK techniques sit on the edges at each node. */
  techniqueCounts: ReadonlyMap<string, number>;
  layout: LayoutResult;
  showLabels: boolean;
  highlight: Highlight | null;
  selection: Selection | null;
  height: number;
  /** Changes when the picture should be fitted to the window again. */
  fitKey: string;
  minimap: boolean;
  onSelect: (selection: Selection | null) => void;
  onHover: (hover: { kind: "node" | "edge"; id: string; x: number; y: number } | null) => void;
}

/** The React Flow canvas. Positions come from `layout`; nothing here moves a node. */
export function GraphCanvas({
  nodes,
  edges,
  techniqueCounts,
  layout,
  showLabels,
  highlight,
  selection,
  height,
  fitKey,
  minimap,
  onSelect,
  onHover,
}: GraphCanvasProps) {
  const markerId = `pt${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
  const { fitView } = useReactFlow();
  const renderAll = nodes.length <= RENDER_ALL_NODES && edges.length <= RENDER_ALL_EDGES;

  const flowNodes = useMemo<FlowNode[]>(
    () =>
      nodes.map((item) => {
        const box = layout.nodes.get(item.id);
        const state: ViewState = !highlight ? "normal" : highlight.nodes.has(item.id) ? "highlight" : "dim";
        const width = box?.width ?? 140;
        const height = box?.height ?? 54;
        return {
          id: item.id,
          type: "pt",
          position: { x: box?.x ?? 0, y: box?.y ?? 0 },
          width,
          height,
          // The size is fixed by the layout, so React Flow need not wait to measure it. Without this a node
          // that is replaced by a new object counts as "not measured" and fitView never runs.
          measured: { width, height },
          // Where the handles are, so edges can be drawn before (and without) any measuring.
          handles: [
            { type: "target", position: Position.Left, x: 0, y: height / 2, width: 1, height: 1 },
            { type: "source", position: Position.Right, x: width - 1, y: height / 2, width: 1, height: 1 },
          ],
          draggable: false,
          connectable: false,
          selected: selection?.kind === "node" && selection.id === item.id,
          ariaLabel: `${item.label}, ${item.type}`,
          data: {
            item,
            role: item.role ?? "",
            paths: item.paths ?? item.path_ids.length,
            techniques: techniqueCounts.get(item.id) ?? 0,
            state,
            selected: selection?.kind === "node" && selection.id === item.id,
          },
        };
      }),
    [nodes, layout, highlight, selection, techniqueCounts],
  );

  const flowEdges = useMemo<FlowEdge[]>(
    () =>
      edges.map((item) => {
        const key = edgeKey(item);
        const route = layout.edges.get(key);
        const state: ViewState = !highlight ? "normal" : highlight.edges.has(key) ? "highlight" : "dim";
        return {
          id: key,
          type: "pt",
          source: item.src,
          target: item.dst,
          selectable: true,
          selected: selection?.kind === "edge" && selection.id === key,
          interactionWidth: 18,
          ariaLabel: `${item.label} from ${item.src} to ${item.dst}`,
          data: {
            item,
            path: routePath(route?.points ?? []),
            label: route?.label ?? null,
            showLabel: showLabels,
            state,
            selected: selection?.kind === "edge" && selection.id === key,
            markerId,
            onPick: (id: string) => onSelect({ kind: "edge", id }),
          },
        };
      }),
    [edges, layout, highlight, selection, showLabels, markerId, onSelect],
  );

  useEffect(() => {
    // Fit after React Flow has taken the new nodes in.
    const timer = window.setTimeout(() => {
      void Promise.resolve(fitView({ padding: 0.05, minZoom: 0.05, maxZoom: 1, duration: 0 })).catch(() => undefined);
    }, 120);
    return () => window.clearTimeout(timer);
  }, [fitKey, fitView]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      onSelect(null);
      return;
    }
    if (event.key !== "Enter" && event.key !== " ") return;
    const target = event.target as HTMLElement;
    const node = target.closest<HTMLElement>(".react-flow__node");
    const edge = target.closest<HTMLElement>(".react-flow__edge");
    if (node?.dataset.id) {
      event.preventDefault();
      onSelect({ kind: "node", id: node.dataset.id });
    } else if (edge?.dataset.id) {
      event.preventDefault();
      onSelect({ kind: "edge", id: edge.dataset.id });
    }
  };

  return (
    <div className="pt-flow" style={{ height }} onKeyDown={onKeyDown}>
      <Markers id={markerId} />
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        nodeTypes={NODE_TYPES}
        edgeTypes={EDGE_TYPES}
        minZoom={0.05}
        maxZoom={2.5}
        fitView
        fitViewOptions={{ padding: 0.05, minZoom: 0.05, maxZoom: 1 }}
        onlyRenderVisibleElements={!renderAll}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable
        selectionKeyCode={null}
        multiSelectionKeyCode={null}
        deleteKeyCode={null}
        zoomOnScroll={false}
        zoomActivationKeyCode={["Control", "Meta"]}
        panOnDrag
        preventScrolling={false}
        onNodeClick={(_event, node) => onSelect({ kind: "node", id: node.id })}
        onEdgeClick={(_event, edge) => onSelect({ kind: "edge", id: edge.id })}
        onPaneClick={() => onSelect(null)}
        onNodeMouseEnter={(event, node) => onHover({ kind: "node", id: node.id, x: event.clientX, y: event.clientY })}
        onNodeMouseMove={(event, node) => onHover({ kind: "node", id: node.id, x: event.clientX, y: event.clientY })}
        onNodeMouseLeave={() => onHover(null)}
        onEdgeMouseEnter={(event, edge) => onHover({ kind: "edge", id: edge.id, x: event.clientX, y: event.clientY })}
        onEdgeMouseMove={(event, edge) => onHover({ kind: "edge", id: edge.id, x: event.clientX, y: event.clientY })}
        onEdgeMouseLeave={() => onHover(null)}
        aria-label="Attack graph. Drag to pan, Ctrl and scroll to zoom, Tab to move between nodes, Enter to open one."
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} />
        <Controls showInteractive={false} position="bottom-left" />
        {minimap && (
          <MiniMap
            pannable
            zoomable
            position="bottom-right"
            ariaLabel="Overview of the whole graph"
            nodeColor={(node) => kindVar((node.data as NodeViewData | undefined)?.item.kind ?? "other")}
            nodeStrokeWidth={0}
          />
        )}
      </ReactFlow>
    </div>
  );
}
