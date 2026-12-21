import { describe, expect, it } from "vitest";
import accountGraph from "../api/fixtures/account-graph.json";
import graph from "../api/fixtures/graph.json";
import type { AccountGraph, MergedGraph } from "../api/types";
import {
  NO_FILTERS,
  edgeKey,
  highlightForPath,
  highlightForSelection,
  layoutSet,
  matchesQuery,
  neighbourhood,
  techniquesOfNode,
  visibleSet,
} from "./model";

const merged = graph as unknown as MergedGraph;
const account = accountGraph as unknown as AccountGraph;
const set = { nodes: merged.nodes, edges: merged.edges };

describe("filters", () => {
  it("shows everything with no filter", () => {
    const shown = visibleSet(layoutSet(merged.nodes, merged.edges, NO_FILTERS), NO_FILTERS);
    expect(shown.nodes).toHaveLength(merged.nodes.length);
    expect(shown.edges).toHaveLength(merged.edges.length);
  });

  it("a kind switch removes those nodes and the edges that end in them", () => {
    const filters = { ...NO_FILTERS, kindsOff: new Set(["data"]) };
    const shown = visibleSet(layoutSet(merged.nodes, merged.edges, filters), filters);
    const data = merged.nodes.filter((node) => node.kind === "data");
    expect(data.length).toBeGreaterThan(0);
    expect(shown.nodes).toHaveLength(merged.nodes.length - data.length);
    const ids = new Set(shown.nodes.map((node) => node.id));
    expect(shown.edges.every((edge) => ids.has(edge.src) && ids.has(edge.dst))).toBe(true);
  });

  it("a search keeps the matching nodes, or their neighbours too", () => {
    const filters = { ...NO_FILTERS, query: "S3" };
    const matching = merged.nodes.filter((node) => matchesQuery(node, "s3"));
    expect(matching.length).toBeGreaterThan(0);
    expect(visibleSet(layoutSet(merged.nodes, merged.edges, filters), filters).nodes).toHaveLength(matching.length);
    const wide = { ...filters, neighbours: true };
    expect(visibleSet(layoutSet(merged.nodes, merged.edges, wide), wide).nodes.length).toBeGreaterThan(matching.length);
  });

  it("only-cut keeps the cut edges and the nodes they touch", () => {
    const filters = { ...NO_FILTERS, onlyCut: true };
    const shown = visibleSet(layoutSet(merged.nodes, merged.edges, filters), filters);
    expect(shown.edges).toHaveLength(merged.edges.filter((edge) => edge.status === "cut").length);
    const touched = new Set(shown.edges.flatMap((edge) => [edge.src, edge.dst]));
    expect(shown.nodes.map((node) => node.id).sort()).toEqual([...touched].sort());
  });

  it("an edge-type switch changes what the layout is computed for", () => {
    const filters = { ...NO_FILTERS, typesOff: new Set(["can-become"]) };
    const input = layoutSet(account.nodes, account.edges, filters);
    expect(input.nodes).toHaveLength(account.nodes.length);
    expect(input.edges).toHaveLength(account.edges.filter((edge) => edge.type !== "can-become").length);
  });

  it("a focus keeps the nodes within the hops", () => {
    const start = account.nodes[0]?.id ?? "";
    const one = neighbourhood(account.edges, start, 1);
    const two = neighbourhood(account.edges, start, 2);
    expect(one.has(start)).toBe(true);
    expect(two.size).toBeGreaterThanOrEqual(one.size);
    const focused = layoutSet(account.nodes, account.edges, { ...NO_FILTERS, focus: { id: start, hops: 1 } });
    expect(focused.nodes.map((n) => n.id).sort()).toEqual([...one].sort());
  });
});

describe("highlight", () => {
  it("a node highlights exactly the nodes of the paths through it", () => {
    const node = merged.nodes.find((item) => item.path_ids.length > 1);
    expect(node).toBeDefined();
    const found = highlightForSelection(set, { kind: "node", id: node?.id ?? "" });
    const wanted = new Set(merged.paths.filter((p) => node?.path_ids.includes(p.id)).flatMap((p) => p.nodes));
    expect([...(found?.nodes ?? [])].sort()).toEqual([...wanted].sort());
    const wantedEdges = new Set(merged.paths.filter((p) => node?.path_ids.includes(p.id)).flatMap((p) => p.edges.map(String)));
    expect([...(found?.edges ?? [])].sort()).toEqual([...wantedEdges].sort());
  });

  it("an edge highlights the paths through it", () => {
    const edge = merged.edges.find((item) => item.path_ids.length > 0);
    const found = highlightForSelection(set, { kind: "edge", id: edgeKey(edge ?? merged.edges[0]!) });
    expect(found?.pathIds).toEqual(edge?.path_ids);
    expect(found?.edges.has(edgeKey(edge ?? merged.edges[0]!))).toBe(true);
  });

  it("a path picked in the toolbar highlights that path", () => {
    const path = merged.paths[0]!;
    const found = highlightForPath(set, path.id, path.label);
    expect([...found.nodes].sort()).toEqual([...path.nodes].sort());
    expect([...found.edges].sort()).toEqual(path.edges.map(String).sort());
  });

  it("a node on no path marks its neighbours instead", () => {
    const loose = account.nodes.find((node) => node.path_ids.length === 0 && node.in_degree! + node.out_degree! > 0);
    expect(loose).toBeDefined();
    const found = highlightForSelection({ nodes: account.nodes, edges: account.edges }, { kind: "node", id: loose?.id ?? "" });
    expect(found?.pathIds).toEqual([]);
    expect(found?.nodes.size).toBeGreaterThan(1);
  });
});

describe("techniquesOfNode", () => {
  it("lists each technique of the edges at a node once", () => {
    const edge = merged.edges.find((item) => item.techniques.length > 0)!;
    const found = techniquesOfNode(edge.src, merged.edges);
    expect(new Set(found.map((t) => t.id)).size).toBe(found.length);
    expect(found.length).toBeGreaterThan(0);
  });
});
