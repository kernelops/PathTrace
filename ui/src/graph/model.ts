// What the graph shows, as plain functions over the API's nodes and edges: which are visible under the
// toolbar's filters, which belong to a highlighted path, and what a node or edge carries. No React here,
// so the rules are easy to test and the browser check can predict the counts from the same payload.
import type { GraphEdgeItem, GraphNodeItem, Technique } from "../api/types";

export const edgeKey = (edge: GraphEdgeItem): string => String(edge.id);

export interface GraphFilters {
  /** Substring of a node's id, label, type, kind or ARN; empty for everything. */
  query: string;
  /** With a query, also show the nodes next to each match. */
  neighbours: boolean;
  /** Node kinds switched off. */
  kindsOff: ReadonlySet<string>;
  /** Edge types switched off. Changing this re-lays the graph out. */
  typesOff: ReadonlySet<string>;
  /** Only the edges the cheapest fixes cut, and the nodes they touch. */
  onlyCut: boolean;
  /** Only the nodes within `hops` of this node (either direction). Re-lays the graph out. */
  focus: { id: string; hops: number } | null;
}

export const NO_FILTERS: GraphFilters = {
  query: "",
  neighbours: false,
  kindsOff: new Set(),
  typesOff: new Set(),
  onlyCut: false,
  focus: null,
};

export function matchesQuery(node: GraphNodeItem, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") return true;
  return [node.id, node.label, node.type, node.kind, node.arn ?? ""].some((part) =>
    part.toLowerCase().includes(needle),
  );
}

/** Node ids within `hops` steps of `start`, following edges either way. */
export function neighbourhood(edges: GraphEdgeItem[], start: string, hops: number): Set<string> {
  const next = new Map<string, Set<string>>();
  const link = (a: string, b: string) => {
    const set = next.get(a) ?? new Set<string>();
    set.add(b);
    next.set(a, set);
  };
  for (const edge of edges) {
    link(edge.src, edge.dst);
    link(edge.dst, edge.src);
  }
  const seen = new Set<string>([start]);
  let frontier = [start];
  for (let step = 0; step < hops; step += 1) {
    const grown: string[] = [];
    for (const id of frontier) {
      for (const other of next.get(id) ?? []) {
        if (!seen.has(other)) {
          seen.add(other);
          grown.push(other);
        }
      }
    }
    frontier = grown;
  }
  return seen;
}

export interface GraphSet {
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
}

/** The set the layout is computed for: after the edge-type switches and the focus. */
export function layoutSet(nodes: GraphNodeItem[], edges: GraphEdgeItem[], filters: GraphFilters): GraphSet {
  let keptEdges = edges.filter((edge) => !filters.typesOff.has(edge.type));
  let keptNodes = nodes;
  if (filters.focus && nodes.some((node) => node.id === filters.focus?.id)) {
    const near = neighbourhood(keptEdges, filters.focus.id, filters.focus.hops);
    keptNodes = nodes.filter((node) => near.has(node.id));
    keptEdges = keptEdges.filter((edge) => near.has(edge.src) && near.has(edge.dst));
  }
  return { nodes: keptNodes, edges: keptEdges };
}

/** What is drawn: the layout set after the kind switches, the search and "only cut edges". */
export function visibleSet(set: GraphSet, filters: GraphFilters): GraphSet {
  let edges = set.edges;
  if (filters.onlyCut) edges = edges.filter((edge) => edge.status === "cut");
  const touched = new Set<string>();
  for (const edge of edges) {
    touched.add(edge.src);
    touched.add(edge.dst);
  }
  let nodes = set.nodes.filter((node) => !filters.kindsOff.has(node.kind));
  if (filters.onlyCut) nodes = nodes.filter((node) => touched.has(node.id));
  if (filters.query.trim() !== "") {
    const matched = new Set(nodes.filter((node) => matchesQuery(node, filters.query)).map((node) => node.id));
    if (filters.neighbours) {
      const allowed = new Set(nodes.map((node) => node.id));
      for (const edge of set.edges) {
        if (matched.has(edge.src) && allowed.has(edge.dst)) matched.add(edge.dst);
        if (matched.has(edge.dst) && allowed.has(edge.src)) matched.add(edge.src);
      }
    }
    nodes = nodes.filter((node) => matched.has(node.id));
  }
  const shown = new Set(nodes.map((node) => node.id));
  return { nodes, edges: edges.filter((edge) => shown.has(edge.src) && shown.has(edge.dst)) };
}

export interface Selection {
  kind: "node" | "edge";
  id: string;
}

export interface Highlight {
  nodes: ReadonlySet<string>;
  edges: ReadonlySet<string>;
  /** What the highlight is for, in words. */
  reason: string;
  pathIds: string[];
}

/** The nodes and edges of the given paths, from the `path_ids` every item carries. */
export function pathMembers(set: GraphSet, pathIds: string[]): { nodes: Set<string>; edges: Set<string> } {
  const wanted = new Set(pathIds);
  const nodes = new Set<string>();
  const edges = new Set<string>();
  for (const node of set.nodes) if (node.path_ids.some((id) => wanted.has(id))) nodes.add(node.id);
  for (const edge of set.edges) if (edge.path_ids.some((id) => wanted.has(id))) edges.add(edgeKey(edge));
  return { nodes, edges };
}

/** What a click highlights: the paths through the node or edge; an item on no path highlights its neighbours. */
export function highlightForSelection(set: GraphSet, selection: Selection): Highlight | null {
  if (selection.kind === "node") {
    const node = set.nodes.find((item) => item.id === selection.id);
    if (!node) return null;
    if (node.path_ids.length > 0) {
      const found = pathMembers(set, node.path_ids);
      return { ...found, reason: `${node.path_ids.length} path(s) through ${node.label}`, pathIds: node.path_ids };
    }
    const nodes = new Set<string>([node.id]);
    const edges = new Set<string>();
    for (const edge of set.edges) {
      if (edge.src === node.id || edge.dst === node.id) {
        edges.add(edgeKey(edge));
        nodes.add(edge.src);
        nodes.add(edge.dst);
      }
    }
    return { nodes, edges, reason: `${node.label} is on no attack path; its neighbours are marked`, pathIds: [] };
  }
  const edge = set.edges.find((item) => edgeKey(item) === selection.id);
  if (!edge) return null;
  if (edge.path_ids.length > 0) {
    const found = pathMembers(set, edge.path_ids);
    return { ...found, reason: `${edge.path_ids.length} path(s) through ${edge.label}`, pathIds: edge.path_ids };
  }
  return {
    nodes: new Set([edge.src, edge.dst]),
    edges: new Set([edgeKey(edge)]),
    reason: `${edge.label} is on no attack path`,
    pathIds: [],
  };
}

export function highlightForPath(set: GraphSet, pathId: string, label: string): Highlight {
  return { ...pathMembers(set, [pathId]), reason: `path ${label}`, pathIds: [pathId] };
}

/** The ATT&CK techniques on the edges that touch a node, each once, in order of first appearance. */
export function techniquesOfNode(nodeId: string, edges: GraphEdgeItem[]): Technique[] {
  const found = new Map<string, Technique>();
  for (const edge of edges) {
    if (edge.src !== nodeId && edge.dst !== nodeId) continue;
    for (const technique of edge.techniques) if (!found.has(technique.id)) found.set(technique.id, technique);
  }
  return [...found.values()];
}

export function countBy<T>(items: T[], key: (item: T) => string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) counts[key(item)] = (counts[key(item)] ?? 0) + 1;
  return counts;
}
