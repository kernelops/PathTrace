// "Show this run": the pipeline diagram for one run instead of the medians of all runs. Everything here is
// worked out from the run's own fields (its five times, its intervals, its inferred state path and its route);
// a step the run did not reach, or has no time for, says so in words and is never shown as zero.
import type { PipelineEdge, PipelineNode, RunFull } from "../api/types";
import { formatDuration } from "../lib/format";

/** Which delivery brings a run to each entry node. The queue and the ingest Lambda serve regional events. */
export const FRONT_DELIVERY: Record<string, string> = {
  EventBridge: "regional",
  IngestQueue: "regional",
  IngestFn: "regional",
  PollFn: "global",
};

/** The entry nodes a run came through, in order. */
export function frontPath(run: RunFull): string[] {
  return run.delivery === "global" ? ["PollFn"] : ["EventBridge", "IngestQueue", "IngestFn"];
}

/** True when the run went through the node: a state is on its inferred path, an entry node is on its delivery. */
export function onRoute(node: Pick<PipelineNode, "id" | "group">, run: RunFull): boolean {
  if (node.group === "state") return run.state_path.includes(node.id);
  return FRONT_DELIVERY[node.id] === run.delivery;
}

/** The seconds one of the run's four intervals took, or null when its start or its end was not recorded. */
export function intervalSeconds(run: RunFull, name: string): number | null {
  return run.intervals.find((item) => item.name === name)?.seconds ?? null;
}

export interface RunFace {
  /** What the node prints on its second line. */
  text: string;
  /** Whether the run went through the node. */
  reached: boolean;
  /** True when the run has a time for this node (its own, or the interval it sits in). */
  timed: boolean;
}

/**
 * The second line of a node for one run. A node that ends an interval prints that interval's seconds; a state
 * between t2 and t3 prints the interval it sits in; every other node says it is not timed separately.
 */
export function runFace(node: PipelineNode, run: RunFull): RunFace {
  if (!onRoute(node, run)) return { text: "not reached", reached: false, timed: false };
  const own = node.timing.filter((entry) => !entry.delivery || entry.delivery === run.delivery);
  if (own.length > 0) {
    const found: string[] = [];
    const missing: string[] = [];
    for (const entry of own) {
      const seconds = intervalSeconds(run, entry.interval);
      if (seconds === null) missing.push(entry.interval);
      else found.push(`${entry.interval} ${formatDuration(seconds)}`);
    }
    const parts = missing.length > 0 ? [...found, `${missing.join(", ")}: no time`] : found;
    return { text: parts.join(", "), reached: true, timed: found.length > 0 };
  }
  if (node.within) {
    const seconds = intervalSeconds(run, node.within.interval);
    return {
      text: seconds === null ? `in ${node.within.interval}: no time` : `in ${node.within.interval}: ${formatDuration(seconds)}`,
      reached: true,
      timed: seconds !== null,
    };
  }
  return { text: "not timed separately", reached: true, timed: false };
}

/** The nodes and edges on the run's route, to be marked in the diagram. */
export function routeHighlight(
  nodes: PipelineNode[],
  edges: PipelineEdge[],
  run: RunFull,
): { nodes: Set<string>; edges: Set<string> } {
  const known = new Set(nodes.map((node) => node.id));
  const order = [...frontPath(run), ...run.state_path].filter((id) => known.has(id));
  const marked = new Set<string>();
  for (let index = 0; index + 1 < order.length; index += 1) {
    const from = order[index];
    const to = order[index + 1];
    const between = edges.filter((edge) => edge.src === from && edge.dst === to);
    const plain = between.filter((edge) => edge.kind !== "catch");
    for (const edge of plain.length > 0 ? plain : between) marked.add(edge.id);
  }
  return { nodes: new Set(order), edges: marked };
}

export type RouteKind = "auto" | "human" | "notify" | "safeguard";
export interface RunRoute {
  kind: RouteKind;
  label: string;
  /** One sentence on how the route was worked out. */
  detail: string;
}

/**
 * Which way the Decide step sent the run, in the four words the page uses. "Skipped by a safeguard" is only said
 * when the run's rule and action would have acted: the file does not record which safeguard stopped it unless it
 * was the minimum severity, which can be read from the severity.
 */
export function runRoute(run: RunFull): RunRoute {
  if (run.effective_route === "remediate") {
    return {
      kind: "auto",
      label: "Automatic",
      detail: run.status === "failed" ? "the plane acted on its own, and the action failed" : "the plane acted on its own, inside its safeguards",
    };
  }
  if (run.effective_route === "approve") {
    const detail =
      run.status === "awaiting_approval"
        ? "waiting for a person to approve or deny"
        : run.status === "denied"
          ? "a person denied it, or did not answer in time (the file does not say which)"
          : "a person approved it";
    return { kind: "human", label: "Human approval", detail };
  }
  if (run.declared_mode === "notify" || run.why_manual) {
    return {
      kind: "notify",
      label: "Notify only",
      detail: run.why_manual ?? "the rule only raises an alert, so nothing was changed",
    };
  }
  if (run.status === "failed") {
    return { kind: "notify", label: "Notify only", detail: "it failed before any action, and the plane recorded the failure" };
  }
  const minimum = run.safeguards.find((item) => item.id === "min_severity")?.outcome ?? "";
  return {
    kind: "safeguard",
    label: "Skipped by a safeguard",
    detail: /below the minimum/.test(minimum)
      ? `the severity (${run.severity}) is below the minimum for acting automatically`
      : "the Decide step recorded it without acting; the file does not say which safeguard (kill switch, cooldown, target check) stopped it",
  };
}

export interface RunTime {
  key: "t0" | "t1" | "t2" | "t3" | "t4";
  label: string;
  value: string | null;
}

/** The five times of a run with their meaning; null means not recorded. */
export function runTimes(run: RunFull): RunTime[] {
  return [
    { key: "t0", label: "event", value: run.t0 },
    { key: "t1", label: "received", value: run.t1 },
    { key: "t2", label: "alert recorded", value: run.t2 },
    { key: "t3", label: "action done", value: run.t3 },
    { key: "t4", label: "verified", value: run.t4 },
  ];
}
