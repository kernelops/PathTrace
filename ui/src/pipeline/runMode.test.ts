import { describe, expect, it } from "vitest";
import autoResponse from "../api/fixtures/auto-response.json";
import type { PipelineEdge, PipelineNode, RunFull } from "../api/types";
import { frontPath, intervalSeconds, onRoute, routeHighlight, runFace, runRoute, runTimes } from "./runMode";

const nodes = autoResponse.pipeline.nodes as unknown as PipelineNode[];
const edges = autoResponse.pipeline.edges as unknown as PipelineEdge[];
const runs = autoResponse.runs as unknown as RunFull[];
const byId = (id: string): PipelineNode => nodes.find((node) => node.id === id) as PipelineNode;
const run = (id: string): RunFull => runs.find((item) => item.run_id === id) as RunFull;

describe("runFace", () => {
  it("prints the run's own seconds on the nodes that end an interval, not the medians", () => {
    const done = run("run-4");
    expect(runFace(byId("EventBridge"), done).text).toMatch(/^received \d/);
    expect(runFace(byId("IngestFn"), done).text).toMatch(/^alerted \d/);
    expect(runFace(byId("VerifyAction"), done).text).toMatch(/^verified \d/);
    for (const node of nodes) expect(runFace(node, done).text).not.toMatch(/median|p95/);
  });

  it("puts the states between t2 and t3 inside the acted interval", () => {
    const face = runFace(byId("Decide"), run("run-4"));
    expect(face.text).toMatch(/^in acted: \d/);
    expect(face.timed).toBe(true);
  });

  it("says a step has no time when the run never got to it, and never prints a zero", () => {
    const waiting = run("run-2");
    expect(waiting.t3).toBeNull();
    expect(intervalSeconds(waiting, "acted")).toBeNull();
    const face = runFace(byId("RequestApproval"), waiting);
    expect(face).toEqual({ text: "in acted: no time", reached: true, timed: false });
    expect(runFace(byId("EventBridge"), waiting).text).toMatch(/^received \d/);
  });

  it("marks nodes the run did not reach, and the entry nodes of the other delivery", () => {
    const regional = run("run-4");
    expect(regional.delivery).toBe("regional");
    expect(runFace(byId("PollFn"), regional)).toEqual({ text: "not reached", reached: false, timed: false });
    expect(runFace(byId("Remediate_start_logging"), regional).reached).toBe(false);
    const polled = run("run-6");
    expect(polled.delivery).toBe("global");
    expect(onRoute(byId("EventBridge"), polled)).toBe(false);
    expect(runFace(byId("PollFn"), polled).text).toMatch(/^received .*alerted /);
  });

  it("leaves a state with no timing of its own as 'not timed separately'", () => {
    expect(runFace(byId("Done"), run("run-4"))).toEqual({ text: "not timed separately", reached: true, timed: false });
  });

  it("names an interval with no time instead of printing zero", () => {
    const broken: RunFull = { ...run("run-4"), intervals: run("run-4").intervals.map((item) => (item.name === "verified" ? { ...item, seconds: null } : item)) };
    expect(runFace(byId("VerifyAction"), broken).text).toBe("verified: no time");
  });
});

describe("runRoute", () => {
  it("tells auto, human approval and notify only apart", () => {
    expect(runRoute(run("run-4")).kind).toBe("auto");
    expect(runRoute(run("run-2"))).toMatchObject({ kind: "human", detail: "waiting for a person to approve or deny" });
    expect(runRoute(run("run-6")).kind).toBe("human");
    expect(runRoute(run("run-6")).detail).toMatch(/denied/);
    const only: RunFull = { ...run("run-4"), effective_route: "record", declared_mode: "notify", status: "done" };
    expect(runRoute(only).kind).toBe("notify");
  });

  it("says 'skipped by a safeguard' only for a run that would have acted, and reads the minimum severity", () => {
    const base: RunFull = { ...run("run-4"), effective_route: "record", declared_mode: "auto", why_manual: null, status: "done" };
    const quiet = runRoute(base);
    expect(quiet.kind).toBe("safeguard");
    expect(quiet.detail).toMatch(/does not say which safeguard/);
    const low: RunFull = {
      ...base,
      safeguards: base.safeguards.map((item) => (item.id === "min_severity" ? { ...item, outcome: "low is below the minimum" } : item)),
    };
    expect(runRoute(low).detail).toMatch(/below the minimum/);
    expect(runRoute({ ...base, why_manual: "needs a person" }).kind).toBe("notify");
  });
});

describe("route and times", () => {
  it("marks the run's route: the entry nodes of its delivery, its state path and the edges between them", () => {
    const done = run("run-4");
    const route = routeHighlight(nodes, edges, done);
    expect([...frontPath(done), ...done.state_path].every((id) => route.nodes.has(id))).toBe(true);
    expect(route.nodes.has("PollFn")).toBe(false);
    expect(route.nodes.size).toBe(frontPath(done).length + done.state_path.length);
    const pair = (a: string, b: string) => edges.find((edge) => edge.src === a && edge.dst === b);
    const first = pair("EventBridge", "IngestQueue") as PipelineEdge;
    expect(route.edges.has(first.id)).toBe(true);
    expect(route.edges.size).toBeGreaterThanOrEqual(done.state_path.length);
  });

  it("uses the Catch edge for a run that failed, since it is the only edge there", () => {
    const failed = run("run-5");
    const route = routeHighlight(nodes, edges, failed);
    const caught = edges.filter((edge) => edge.kind === "catch" && route.edges.has(edge.id));
    expect(caught.length).toBeGreaterThan(0);
  });

  it("lists the five times with null for the ones the file does not hold", () => {
    const times = runTimes(run("run-2"));
    expect(times.map((time) => time.key)).toEqual(["t0", "t1", "t2", "t3", "t4"]);
    expect(times.find((time) => time.key === "t3")?.value).toBeNull();
    expect(times.find((time) => time.key === "t0")?.value).not.toBeNull();
  });
});
