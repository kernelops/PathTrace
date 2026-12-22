import { describe, expect, it } from "vitest";
import accountGraph from "../api/fixtures/account-graph.json";
import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { layoutGraph, type Box } from "./layout";
import { edgeKey } from "./model";
import { FIT_ALL_MIN_ZOOM, MIN_TEXT_PX, READABLE_ZOOM, allTarget, flowTarget, pathTarget, viewportFor, type ViewTarget } from "./viewport";

const NODE_LABEL_PX = 13;
const box = (x: number, y: number, width: number, height: number): Box => ({ x, y, width, height });
const target = (bounds: Box, extra: Partial<ViewTarget> = {}): ViewTarget => ({ bounds, minZoom: READABLE_ZOOM, maxZoom: 1, ...extra });

describe("viewportFor", () => {
  it("centres a graph that fits and never zooms past one", () => {
    const view = viewportFor(target(box(100, 100, 400, 200)), { width: 1000, height: 600 });
    expect(view.zoom).toBe(1);
    expect(view.x).toBeCloseTo(200);
    expect(view.y).toBeCloseTo(100);
  });

  it("fits a graph that is a little too large down to the floor", () => {
    const view = viewportFor(target(box(0, 0, 1800, 400)), { width: 1300, height: 900 });
    expect(view.zoom).toBeCloseTo((1300 - 48) / 1800);
    expect(view.zoom).toBeGreaterThanOrEqual(READABLE_ZOOM - 1e-9);
  });

  it("holds the readable zoom for a graph that is far too large, starting at its top left", () => {
    const view = viewportFor(target(box(24, 24, 3000, 2000)), { width: 1300, height: 900 });
    expect(view.zoom).toBe(READABLE_ZOOM);
    expect(view.x).toBeCloseTo(24 - 24 * READABLE_ZOOM);
    expect(view.y).toBeCloseTo(24 - 24 * READABLE_ZOOM);
  });

  it("centres on the anchor across an axis that overflows, and stays inside the bounds", () => {
    const wide = target(box(24, 24, 3000, 300), { anchor: { x: 1500 } });
    const centred = viewportFor(wide, { width: 1300, height: 900 });
    expect(centred.zoom).toBe(READABLE_ZOOM);
    // the anchor is in the middle of the window
    expect(centred.x + 1500 * centred.zoom).toBeCloseTo(650);
    const edge = viewportFor(target(box(24, 24, 3000, 300), { anchor: { x: 0 } }), { width: 1300, height: 900 });
    expect(edge.x).toBeCloseTo(24 - 24 * READABLE_ZOOM);
    const far = viewportFor(target(box(24, 24, 3000, 300), { anchor: { x: 99999 } }), { width: 1300, height: 900 });
    expect(far.x + (24 + 3000) * far.zoom).toBeCloseTo(1300 - 24);
  });

  it("ignores the anchor on an axis where everything fits", () => {
    const view = viewportFor(target(box(0, 0, 200, 3000), { anchor: { x: 5000 } }), { width: 1300, height: 900 });
    expect(view.x).toBeCloseTo((1300 - 200 * view.zoom) / 2);
  });

  it("keeps node names at 9 px or more on screen whenever the floor is the readable zoom", () => {
    expect(NODE_LABEL_PX * READABLE_ZOOM).toBeGreaterThanOrEqual(MIN_TEXT_PX);
    for (const size of [1200, 4000, 20000]) {
      const view = viewportFor(target(box(0, 0, size, size)), { width: 1360, height: 900 });
      expect(NODE_LABEL_PX * view.zoom).toBeGreaterThanOrEqual(MIN_TEXT_PX);
    }
  });

  it("does not divide by zero for an empty graph", () => {
    const view = viewportFor(target(box(0, 0, 0, 0)), { width: 1000, height: 600 });
    expect(Number.isFinite(view.x) && Number.isFinite(view.y)).toBe(true);
    expect(view.zoom).toBe(1);
  });
});

describe("first views", () => {
  const nodes = accountGraph.nodes as unknown as GraphNodeItem[];
  const edges = accountGraph.edges as unknown as GraphEdgeItem[];
  const layout = layoutGraph(
    nodes.map((node) => ({ id: node.id, label: node.label, metaWidth: 150 })),
    edges.map((edge) => ({ id: edgeKey(edge), src: edge.src, dst: edge.dst, label: edge.label })),
  );

  it("opens the account graph on the nodes that sit on attack paths, not on the whole graph", () => {
    const onPath = nodes.filter((node) => (node.paths ?? node.path_ids.length) > 0);
    expect(onPath.length).toBeGreaterThan(0);
    const first = pathTarget(nodes, edges, layout, true);
    for (const node of onPath) {
      const at = layout.nodes.get(node.id) as Box;
      expect(at.x).toBeGreaterThanOrEqual(first.bounds.x - 0.5);
      expect(at.x + at.width).toBeLessThanOrEqual(first.bounds.x + first.bounds.width + 0.5);
      expect(at.y).toBeGreaterThanOrEqual(first.bounds.y - 0.5);
      expect(at.y + at.height).toBeLessThanOrEqual(first.bounds.y + first.bounds.height + 0.5);
    }
    expect(first.minZoom).toBe(READABLE_ZOOM);
  });

  it("falls back to every node when none is on a path", () => {
    const bare = nodes.map((node) => ({ ...node, paths: 0, path_ids: [] }));
    const first = pathTarget(bare, edges, layout, false);
    const everything = allTarget(layout, false);
    expect(first.bounds).toEqual(everything.bounds);
  });

  it("counts edge labels in the bounds, so a label at the edge is not cut off", () => {
    const withLabels = allTarget(layout, true).bounds;
    const withoutLabels = allTarget(layout, false).bounds;
    expect(withLabels.width).toBeGreaterThanOrEqual(withoutLabels.width);
    for (const route of layout.edges.values()) {
      if (!route.label) continue;
      expect(route.label.x).toBeGreaterThanOrEqual(withLabels.x - 0.5);
      expect(route.label.x + route.label.width).toBeLessThanOrEqual(withLabels.x + withLabels.width + 0.5);
      expect(route.label.y + route.label.height).toBeLessThanOrEqual(withLabels.y + withLabels.height + 0.5);
    }
  });

  it("fits the whole graph for Fit all, with no readable floor", () => {
    expect(allTarget(layout, true).minZoom).toBe(FIT_ALL_MIN_ZOOM);
  });

  it("opens the pipeline at the readable zoom, centred across the flow on its first state", () => {
    const ids = ["a", "b", "c", "d"];
    const wide = layoutGraph(
      ids.map((id) => ({ id, label: id })),
      [
        { id: "1", src: "a", dst: "b", label: "" },
        { id: "2", src: "a", dst: "c", label: "x" },
        { id: "3", src: "a", dst: "d", label: "y" },
      ],
      { direction: "TB" },
    );
    const flow = flowTarget(wide, "a", "TB");
    expect(flow.minZoom).toBe(READABLE_ZOOM);
    const a = wide.nodes.get("a") as Box;
    expect(flow.anchor?.x).toBeCloseTo(a.x + a.width / 2);
    expect(flow.anchor?.y).toBeUndefined();
    const across = flowTarget(wide, "a", "LR");
    expect(across.anchor?.x).toBeUndefined();
    expect(across.anchor?.y).toBeCloseTo(a.y + a.height / 2);
  });
});
