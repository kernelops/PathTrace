import { describe, expect, it } from "vitest";
import type { PipelineEdge, PipelineNode } from "../api/types";
import { heatScale, neighbourhood, nodeValue, visibleEdges, wrapLabel } from "./model";

const node = (id: string, median: number | null, runs: number): PipelineNode => ({
  id,
  label: id,
  group: "state",
  type: "Task",
  comment: null,
  start: false,
  end: false,
  next: null,
  default: null,
  timing: median === null ? [] : [{ interval: "alerted", delivery: "regional", text: "", stats: { n: 3, median, p95: median, max: median } }],
  within: null,
  runs,
  timed: median !== null,
});

describe("pipeline model", () => {
  it("breaks a label at spaces and cuts a word that is too long", () => {
    expect(wrapLabel("Remediate reenable public access block", 20)).toEqual({ lines: 2, chars: 19 });
    expect(wrapLabel("short", 20)).toEqual({ lines: 1, chars: 5 });
    expect(wrapLabel("a".repeat(45), 20)).toEqual({ lines: 3, chars: 20 });
  });

  it("gives a node a value only when it ends a timed interval or has runs", () => {
    expect(nodeValue(node("a", 2.5, 4), "median")).toBe(2.5);
    expect(nodeValue(node("b", null, 4), "median")).toBeNull();
    expect(nodeValue(node("b", null, 4), "runs")).toBe(4);
    expect(nodeValue(node("b", null, 4), "type")).toBeNull();
  });

  it("shades five steps, none for no value, and the biggest value gets the darkest", () => {
    const scale = heatScale([null, 1, 10, 200], "median");
    expect(scale.level(null)).toBe(0);
    expect(scale.level(200)).toBe(5);
    expect(scale.level(1)).toBeLessThan(scale.level(10));
    expect(scale.level(10)).toBeLessThanOrEqual(scale.level(200));
    expect(scale.ranges).toHaveLength(5);
    const linear = heatScale([0, 5, 10], "runs");
    expect(linear.level(0)).toBe(0);
    expect(linear.level(10)).toBe(5);
  });

  it("finds the edges and nodes around a node and drops the switched-off kinds", () => {
    const edges: PipelineEdge[] = [
      { id: "e0", src: "a", dst: "b", kind: "next", label: "" },
      { id: "e1", src: "b", dst: "c", kind: "catch", label: "States.ALL" },
      { id: "e2", src: "c", dst: "d", kind: "next", label: "" },
    ];
    const around = neighbourhood("b", edges);
    expect([...around.nodes].sort()).toEqual(["a", "b", "c"]);
    expect([...around.edges].sort()).toEqual(["e0", "e1"]);
    expect(visibleEdges(edges, new Set(["catch"])).map((e) => e.id)).toEqual(["e0", "e2"]);
  });
});
