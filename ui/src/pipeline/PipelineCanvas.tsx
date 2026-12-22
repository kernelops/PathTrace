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
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { memo, useId, useMemo } from "react";
import type { PipelineEdge, PipelineNode } from "../api/types";
import { Markers } from "../graph/GraphCanvas";
import { routePath, type Box, type LayoutResult } from "../graph/layout";
import { useFirstView, useShowTarget, type ViewTarget } from "../graph/viewport";
import { faceTiming, KIND_OF_TYPE, type ColorBy } from "./model";
import type { RunFace } from "./runMode";

type ViewState = "normal" | "highlight" | "dim";

interface NodeData extends Record<string, unknown> {
  item: PipelineNode;
  heat: number;
  mode: ColorBy;
  state: ViewState;
  selected: boolean;
  /** One run's face for this node, in "show this run" mode; null shows the medians of all runs. */
  run: RunFace | null;
}
interface EdgeData extends Record<string, unknown> {
  item: PipelineEdge;
  path: string;
  label: Box | null;
  state: ViewState;
  selected: boolean;
  markerId: string;
  onPick: (id: string) => void;
}
type FlowNode = Node<NodeData, "step">;
type FlowEdge = Edge<EdgeData, "step">;

/** The edge kinds map onto the status styles the attack graphs already have: Catch is the red failure route. */
const STATUS_OF_KIND: Record<PipelineEdge["kind"], string> = {
  front: "normal",
  next: "normal",
  choice: "conditional",
  default: "normal",
  catch: "cut",
};

const StepNode = memo(function StepNode({ data }: NodeProps<FlowNode>) {
  const { item, heat, mode, state, selected, run } = data;
  const timed = item.timed;
  return (
    <div
      className="pt-node pl-node"
      data-node={item.id}
      data-kind={KIND_OF_TYPE[item.type] ?? "other"}
      data-step-type={item.type}
      data-group={item.group}
      data-timed={timed ? "true" : "false"}
      data-heat={mode === "type" ? undefined : heat}
      data-color-by={mode}
      data-runs={item.runs}
      data-state={state}
      data-selected={selected ? "true" : "false"}
      data-run-state={run ? (run.reached ? "reached" : "not-reached") : undefined}
      data-run-timed={run ? (run.timed ? "true" : "false") : undefined}
    >
      <Handle type="target" position={Position.Left} className="pt-handle" isConnectable={false} />
      <div className="pt-node-label">{item.label}</div>
      <div className="pt-node-meta">
        <span className="pt-node-type">{item.type}</span>
        {run ? (
          <span className="pt-badge" data-badge="route" title="Whether this run went through the state (worked out from its status)">
            {run.reached ? "on route" : "off route"}
          </span>
        ) : (
          <span className="pt-badge" data-badge="runs" title="Runs that went through this state (worked out from each run's status)">
            {item.runs} {item.runs === 1 ? "run" : "runs"}
          </span>
        )}
      </div>
      <div className="pt-node-counts" data-face="timing">
        {run ? run.text : faceTiming(item)}
      </div>
      <Handle type="source" position={Position.Right} className="pt-handle" isConnectable={false} />
    </div>
  );
});

const StepEdge = memo(function StepEdge({ id, data }: EdgeProps<FlowEdge>) {
  if (!data) return null;
  const { item, path, label, state, selected, markerId, onPick } = data;
  const status = STATUS_OF_KIND[item.kind];
  return (
    <>
      <g className="pt-edge" data-edge={id} data-status={status} data-type={item.kind} data-state={state} data-selected={selected ? "true" : "false"}>
        <path className="pt-edge-hit" d={path} fill="none" />
        <path className="pt-edge-line" d={path} fill="none" markerEnd={`url(#${markerId}-${status})`} />
      </g>
      {item.label !== "" && label && (
        <EdgeLabelRenderer>
          <div
            className="pt-edge-label nodrag nopan"
            data-edge-label={id}
            data-status={status}
            data-type={item.kind}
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

const NODE_TYPES = { step: StepNode };
const EDGE_TYPES = { step: StepEdge };

export interface PipelineSelection {
  kind: "node" | "edge";
  id: string;
}

export interface PipelineCanvasProps {
  nodes: PipelineNode[];
  edges: PipelineEdge[];
  layout: LayoutResult;
  mode: ColorBy;
  heat: (node: PipelineNode) => number;
  /** The faces of one run, by node id, in "show this run" mode; null shows the medians of all runs. */
  faces: ReadonlyMap<string, RunFace> | null;
  highlight: { nodes: Set<string>; edges: Set<string> } | null;
  selection: PipelineSelection | null;
  height: number;
  fitKey: string;
  /** What the first view shows: the start of the flow at a readable zoom. */
  firstView: ViewTarget;
  minimap: boolean;
  onSelect: (selection: PipelineSelection | null) => void;
}

/** The React Flow canvas of the pipeline. Positions come from the layout; nothing here moves a node. */
export function PipelineCanvas({ nodes, edges, layout, mode, heat, faces, highlight, selection, height, fitKey, firstView, minimap, onSelect }: PipelineCanvasProps) {
  const markerId = `pl${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
  const show = useShowTarget();
  const flowNodes = useMemo<FlowNode[]>(
    () =>
      nodes.map((item) => {
        const box = layout.nodes.get(item.id);
        const width = box?.width ?? 140;
        const boxHeight = box?.height ?? 70;
        const state: ViewState = !highlight ? "normal" : highlight.nodes.has(item.id) ? "highlight" : "dim";
        const selected = selection?.kind === "node" && selection.id === item.id;
        const face = faces?.get(item.id) ?? null;
        return {
          id: item.id,
          type: "step",
          position: { x: box?.x ?? 0, y: box?.y ?? 0 },
          width,
          height: boxHeight,
          measured: { width, height: boxHeight },
          handles: [
            { type: "target", position: Position.Left, x: 0, y: boxHeight / 2, width: 1, height: 1 },
            { type: "source", position: Position.Right, x: width - 1, y: boxHeight / 2, width: 1, height: 1 },
          ],
          draggable: false,
          connectable: false,
          selected,
          ariaLabel: `${item.label}, ${item.type}, ${face ? face.text : faceTiming(item)}`,
          data: { item, heat: heat(item), mode, state, selected, run: face },
        };
      }),
    [nodes, layout, highlight, selection, mode, heat, faces],
  );
  const flowEdges = useMemo<FlowEdge[]>(
    () =>
      edges.map((item) => {
        const route = layout.edges.get(item.id);
        const state: ViewState = !highlight ? "normal" : highlight.edges.has(item.id) ? "highlight" : "dim";
        const selected = selection?.kind === "edge" && selection.id === item.id;
        return {
          id: item.id,
          type: "step",
          source: item.src,
          target: item.dst,
          selectable: true,
          selected,
          interactionWidth: 18,
          ariaLabel: `${item.kind} edge from ${item.src} to ${item.dst}${item.label ? `, ${item.label}` : ""}`,
          data: {
            item,
            path: routePath(route?.points ?? []),
            label: route?.label ?? null,
            state,
            selected,
            markerId,
            onPick: (id: string) => onSelect({ kind: "edge", id }),
          },
        };
      }),
    [edges, layout, highlight, selection, markerId, onSelect],
  );
  useFirstView(firstView, fitKey, show);
  return (
    <div
      className="pt-flow"
      style={{ height }}
      onKeyDown={(event) => {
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
      }}
    >
      <Markers id={markerId} />
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        nodeTypes={NODE_TYPES}
        edgeTypes={EDGE_TYPES}
        minZoom={0.05}
        maxZoom={2.5}
        onlyRenderVisibleElements={false}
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
        aria-label="Response pipeline. Drag to pan, Ctrl and scroll to zoom, Tab to move between states, Enter to open one."
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1.2} />
        <Controls showInteractive={false} position="bottom-left" />
        {minimap && (
          <MiniMap
            pannable
            zoomable
            position="bottom-right"
            ariaLabel="Overview of the whole pipeline"
            nodeColor={(node) => `var(--kind-${KIND_OF_TYPE[(node.data as NodeData | undefined)?.item.type ?? ""] ?? "other"})`}
            nodeStrokeWidth={0}
          />
        )}
      </ReactFlow>
    </div>
  );
}
