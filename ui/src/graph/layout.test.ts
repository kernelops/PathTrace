import { describe, expect, it } from "vitest";
import accountGraph from "../api/fixtures/account-graph.json";
import graph from "../api/fixtures/graph.json";
import { boundsOf, findOverlaps, layoutGraph, nodeSize, routePath, type Box, type LayoutEdgeInput, type LayoutNodeInput } from "./layout";

function inputsOf(source: { nodes: { id: string; label: string }[]; edges: { id: number | string; src: string; dst: string; label: string }[] }) {
  const nodes: LayoutNodeInput[] = source.nodes.map((node) => ({ id: node.id, label: node.label, metaWidth: 150 }));
  const edges: LayoutEdgeInput[] = source.edges.map((edge) => ({ id: String(edge.id), src: edge.src, dst: edge.dst, label: edge.label }));
  return { nodes, edges };
}

/** A repeatable pseudo-random generator, so the synthetic graph is the same on every run. */
function lcg(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state * 1664525 + 1013904223) % 4294967296;
    return state / 4294967296;
  };
}

function synthetic(count: number, isolated: number) {
  const random = lcg(7);
  const nodes: LayoutNodeInput[] = [];
  for (let i = 0; i < count; i += 1) {
    const length = 6 + Math.floor(random() * 45);
    nodes.push({ id: `n${i}`, label: `${"role-name-".repeat(6)}${i}`.slice(0, length), metaWidth: 120 + random() * 120 });
  }
  const edges: LayoutEdgeInput[] = [];
  for (let i = 0; i < count - isolated; i += 1) {
    const fan = 1 + Math.floor(random() * 3);
    for (let k = 0; k < fan; k += 1) {
      const target = i + 1 + Math.floor(random() * 6);
      if (target < count - isolated) edges.push({ id: `e${edges.length}`, src: `n${i}`, dst: `n${target}`, label: `can-access${random() < 0.5 ? " tcp/443" : ""}` });
    }
  }
  return { nodes, edges };
}

function allBoxes(result: ReturnType<typeof layoutGraph>): { nodes: Box[]; labels: Box[] } {
  return {
    nodes: [...result.nodes.values()],
    labels: [...result.edges.values()].flatMap((route) => (route.label ? [route.label] : [])),
  };
}

describe("layoutGraph", () => {
  it("places the demo merged graph with no two node boxes touching", () => {
    const { nodes, edges } = inputsOf(graph);
    const result = layoutGraph(nodes, edges);
    const boxes = allBoxes(result);
    expect(boxes.nodes).toHaveLength(graph.nodes.length);
    expect(findOverlaps(boxes.nodes, 4)).toEqual([]);
    expect(result.edges.size).toBe(graph.edges.length);
  });

  it("keeps every edge label off every node and off every other label", () => {
    const { nodes, edges } = inputsOf(graph);
    const boxes = allBoxes(layoutGraph(nodes, edges));
    expect(boxes.labels).toHaveLength(graph.edges.length);
    expect(findOverlaps([...boxes.nodes, ...boxes.labels], 2)).toEqual([]);
  });

  it("places a synthetic graph of 120 nodes with no overlap", () => {
    const { nodes, edges } = synthetic(120, 0);
    const result = layoutGraph(nodes, edges);
    const boxes = allBoxes(result);
    expect(boxes.nodes).toHaveLength(120);
    expect(findOverlaps(boxes.nodes)).toEqual([]);
    expect(findOverlaps([...boxes.nodes, ...boxes.labels])).toEqual([]);
  });

  it("packs nodes that have no edge into rows under the graph instead of one tall column", () => {
    const { nodes, edges } = synthetic(120, 40);
    const result = layoutGraph(nodes, edges);
    const boxes = allBoxes(result);
    expect(result.isolated.size).toBeGreaterThanOrEqual(40);
    expect(findOverlaps(boxes.nodes)).toEqual([]);
    const connected = [...result.nodes].filter(([id]) => !result.isolated.has(id)).map(([, box]) => box);
    const grid = [...result.nodes].filter(([id]) => result.isolated.has(id)).map(([, box]) => box);
    expect(Math.min(...grid.map((box) => box.y))).toBeGreaterThan(boundsOf(connected).y + boundsOf(connected).height);
    // wider than tall in rows, not a column of 40
    expect(new Set(grid.map((box) => Math.round(box.y))).size).toBeLessThan(grid.length / 2);
  });

  it("lays out the whole account graph, with and without can-become", () => {
    const all = inputsOf(accountGraph);
    const without = { nodes: all.nodes, edges: all.edges.filter((_, i) => accountGraph.edges[i]?.type !== "can-become") };
    for (const input of [all, without]) {
      const result = layoutGraph(input.nodes, input.edges, { labels: input.edges.length < 400 });
      expect(result.nodes.size).toBe(accountGraph.nodes.length);
      expect(findOverlaps([...result.nodes.values()])).toEqual([]);
    }
  });

  it("is the same every time", () => {
    const { nodes, edges } = inputsOf(graph);
    const a = layoutGraph(nodes, edges);
    const b = layoutGraph(nodes, edges);
    expect([...a.nodes]).toEqual([...b.nodes]);
  });

  it("ignores an edge whose end is not among the nodes", () => {
    const result = layoutGraph([{ id: "a", label: "a" }], [{ id: "x", src: "a", dst: "missing", label: "uses" }]);
    expect(result.edges.size).toBe(0);
    expect(result.nodes.size).toBe(1);
  });
});

describe("nodeSize", () => {
  it("grows in height for a long name and never exceeds the width limit", () => {
    const short = nodeSize("sg:pt-web", 100);
    const long = nodeSize("x".repeat(70), 100);
    expect(long.height).toBeGreaterThan(short.height);
    expect(long.width).toBeLessThanOrEqual(340);
  });

  it("is wide enough for the second line", () => {
    expect(nodeSize("a", 300).width).toBeGreaterThanOrEqual(300);
  });
});

describe("routePath", () => {
  it("draws a line for two points and a curve for more", () => {
    expect(routePath([])).toBe("");
    expect(routePath([{ x: 0, y: 0 }, { x: 10, y: 10 }])).toBe("M0,0 L10,10");
    const curve = routePath([{ x: 0, y: 0 }, { x: 10, y: 5 }, { x: 20, y: 0 }]);
    expect(curve.startsWith("M0,0 C")).toBe(true);
    expect(curve.match(/C/g)).toHaveLength(2);
  });
});
