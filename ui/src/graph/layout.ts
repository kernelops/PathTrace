// Left-to-right layered layout for the attack graphs (dagre). A pure function: the same input gives the same
// boxes. Node boxes are sized from their text, so a label never spills out of its box, and two boxes never
// overlap. Edge labels take part in the layout (each one is a small box between two columns), so a label
// sits on its edge and not on top of a node or another label.
import dagre from "@dagrejs/dagre";

export interface Size {
  width: number;
  height: number;
}
export interface Point {
  x: number;
  y: number;
}
/** A box by its top-left corner, in graph coordinates. */
export interface Box extends Size {
  x: number;
  y: number;
}
export interface LayoutNodeInput {
  id: string;
  label: string;
  /** Width of the lines under the name (type and role, then the counts), in pixels. */
  metaWidth?: number;
  /** Whether there is a third line with the path and ATT&CK counts. */
  counts?: boolean;
  /** The label already broken into lines (by words): its line count and the longest line, in characters. */
  wrap?: { lines: number; chars: number };
}
export interface LayoutEdgeInput {
  id: string;
  src: string;
  dst: string;
  label: string;
}
export interface LayoutOptions {
  /** Give each edge a box for its label (default true). */
  labels?: boolean;
  direction?: "LR" | "TB";
}
export interface EdgeRoute {
  /** The line, from the edge of the source box to the edge of the target box. */
  points: Point[];
  label: Box | null;
}
export interface LayoutResult {
  nodes: Map<string, Box>;
  edges: Map<string, EdgeRoute>;
  /** Nodes with no edge in this layout: they are packed in a grid under the connected graph. */
  isolated: Set<string>;
  width: number;
  height: number;
}

/** Labels are monospace 13px: one character is at most this wide in any common monospace font. */
export const LABEL_CHAR_PX = 7.9;
export const MAX_LABEL_CHARS = 30;
export const EDGE_CHAR_PX = 6.9;
const NODE_PAD_X = 28;
const LINE_PX = 18;
const META_PX = 18;
const COUNTS_PX = 16;
const NODE_PAD_Y = 14;

export function nodeSize(label: string, metaWidth = 0, counts = false, wrap?: { lines: number; chars: number }): Size {
  const chars = Math.max(1, label.length);
  const lines = wrap ? Math.max(1, wrap.lines) : Math.ceil(chars / MAX_LABEL_CHARS);
  const textWidth = (wrap ? Math.max(1, wrap.chars) : Math.min(chars, MAX_LABEL_CHARS)) * LABEL_CHAR_PX;
  const width = Math.min(340, Math.max(112, Math.ceil(Math.max(textWidth, metaWidth) + NODE_PAD_X)));
  return { width, height: NODE_PAD_Y + lines * LINE_PX + META_PX + (counts ? COUNTS_PX : 0) };
}

export function edgeLabelSize(label: string): Size {
  return { width: Math.ceil(label.length * EDGE_CHAR_PX + 16), height: 22 };
}

const GRID_GAP = 14;
const GRID_MARGIN = 24;
const GRID_MIN_WIDTH = 960;

export function layoutGraph(
  nodes: LayoutNodeInput[],
  edges: LayoutEdgeInput[],
  options: LayoutOptions = {},
): LayoutResult {
  const labels = options.labels ?? true;
  const known = new Set(nodes.map((node) => node.id));
  const used = edges.filter((edge) => known.has(edge.src) && known.has(edge.dst));
  const connectedIds = new Set<string>();
  for (const edge of used) {
    connectedIds.add(edge.src);
    connectedIds.add(edge.dst);
  }
  const connected = nodes.filter((node) => connectedIds.has(node.id));
  const isolated = nodes.filter((node) => !connectedIds.has(node.id));

  const graph = new dagre.graphlib.Graph({ multigraph: true });
  graph.setGraph({
    rankdir: options.direction ?? "LR",
    nodesep: 16,
    ranksep: 36,
    edgesep: 12,
    marginx: GRID_MARGIN,
    marginy: GRID_MARGIN,
    acyclicer: "greedy",
  });
  graph.setDefaultEdgeLabel(() => ({}));
  for (const node of connected) graph.setNode(node.id, nodeSize(node.label, node.metaWidth, node.counts, node.wrap));
  for (const edge of used) {
    graph.setEdge(
      edge.src,
      edge.dst,
      labels ? { ...edgeLabelSize(edge.label), labelpos: "c" as const } : {},
      edge.id,
    );
  }
  dagre.layout(graph);
  const placed = new Map<string, Box>();
  for (const node of connected) {
    const box = graph.node(node.id);
    placed.set(node.id, { x: box.x - box.width / 2, y: box.y - box.height / 2, width: box.width, height: box.height });
  }
  const routes = new Map<string, EdgeRoute>();
  for (const edge of used) {
    const route = graph.edge({ v: edge.src, w: edge.dst, name: edge.id });
    const points: Point[] = (route.points ?? []).map((p: Point) => ({ x: p.x, y: p.y }));
    const hasLabel =
      labels && typeof route.x === "number" && typeof route.y === "number" && typeof route.width === "number";
    routes.set(edge.id, {
      points,
      label: hasLabel
        ? {
            x: route.x - route.width / 2,
            y: route.y - (route.height ?? 22) / 2,
            width: route.width,
            height: route.height ?? 22,
          }
        : null,
    });
  }
  const info = connected.length > 0 ? graph.graph() : { width: 0, height: 0 };
  let width = info.width ?? 0;
  let height = info.height ?? 0;

  // Nodes without an edge would stack into one very tall column; lay them out as rows under the graph.
  if (isolated.length > 0) {
    const target = Math.max(width, GRID_MIN_WIDTH);
    let x = GRID_MARGIN;
    let y = connected.length > 0 ? height + 40 : GRID_MARGIN;
    let rowHeight = 0;
    const sorted = [...isolated].sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
    for (const node of sorted) {
      const size = nodeSize(node.label, node.metaWidth, node.counts, node.wrap);
      if (x > GRID_MARGIN && x + size.width > target) {
        x = GRID_MARGIN;
        y += rowHeight + GRID_GAP;
        rowHeight = 0;
      }
      placed.set(node.id, { x, y, ...size });
      width = Math.max(width, x + size.width + GRID_MARGIN);
      x += size.width + GRID_GAP;
      rowHeight = Math.max(rowHeight, size.height);
    }
    height = y + rowHeight + GRID_MARGIN;
  }
  return { nodes: placed, edges: routes, isolated: new Set(isolated.map((node) => node.id)), width, height };
}

/** True when the two boxes share area, or sit closer than `gap` pixels. */
export function boxesOverlap(a: Box, b: Box, gap = 0): boolean {
  const w = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
  const h = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
  return w + gap > 0 && h + gap > 0;
}

/** Every pair of boxes (by index) that overlap. */
export function findOverlaps(boxes: Box[], gap = 0): [number, number][] {
  const found: [number, number][] = [];
  for (let i = 0; i < boxes.length; i += 1) {
    for (let j = i + 1; j < boxes.length; j += 1) {
      const a = boxes[i];
      const b = boxes[j];
      if (a && b && boxesOverlap(a, b, gap)) found.push([i, j]);
    }
  }
  return found;
}

const round = (value: number): string => (Math.round(value * 10) / 10).toString();

/**
 * An SVG path through the layout's points: a straight line for two points, a smooth curve (Catmull-Rom
 * turned into cubic Béziers) for more.
 */
export function routePath(points: Point[]): string {
  const [first] = points;
  if (!first) return "";
  if (points.length === 1) return `M${round(first.x)},${round(first.y)}`;
  if (points.length === 2) {
    const last = points[1] as Point;
    return `M${round(first.x)},${round(first.y)} L${round(last.x)},${round(last.y)}`;
  }
  let d = `M${round(first.x)},${round(first.y)}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[Math.max(0, i - 1)] as Point;
    const p1 = points[i] as Point;
    const p2 = points[i + 1] as Point;
    const p3 = points[Math.min(points.length - 1, i + 2)] as Point;
    const c1 = { x: p1.x + (p2.x - p0.x) / 6, y: p1.y + (p2.y - p0.y) / 6 };
    const c2 = { x: p2.x - (p3.x - p1.x) / 6, y: p2.y - (p3.y - p1.y) / 6 };
    d += ` C${round(c1.x)},${round(c1.y)} ${round(c2.x)},${round(c2.y)} ${round(p2.x)},${round(p2.y)}`;
  }
  return d;
}

/** The smallest box that holds every box. */
export function boundsOf(boxes: Box[]): Box {
  if (boxes.length === 0) return { x: 0, y: 0, width: 0, height: 0 };
  const left = Math.min(...boxes.map((b) => b.x));
  const top = Math.min(...boxes.map((b) => b.y));
  const right = Math.max(...boxes.map((b) => b.x + b.width));
  const bottom = Math.max(...boxes.map((b) => b.y + b.height));
  return { x: left, y: top, width: right - left, height: bottom - top };
}
