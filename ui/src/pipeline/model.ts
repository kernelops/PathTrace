import { scaleSymlog } from "d3-scale";
import type { PipelineEdge, PipelineNode, PipelineTiming } from "../api/types";
import { formatDuration } from "../lib/format";

export type ColorBy = "type" | "median" | "runs";
export type EdgeKind = PipelineEdge["kind"];
export const EDGE_KINDS: { kind: EdgeKind; label: string; help: string }[] = [
  { kind: "front", label: "Entry", help: "How an event reaches the state machine: EventBridge, the queue, the Lambdas." },
  { kind: "next", label: "Next", help: "The state that follows when this one succeeds." },
  { kind: "choice", label: "Choice", help: "A branch taken when its condition is true. The label is the condition." },
  { kind: "default", label: "Default", help: "The branch a Choice takes when no condition is true." },
  { kind: "catch", label: "Catch", help: "Where a failure goes after the retries are used up." },
];

/** The kind colour a state type takes, from the same tokens the attack graphs use. */
export const KIND_OF_TYPE: Record<string, string> = {
  Service: "compute",
  Task: "role",
  Choice: "network",
  Succeed: "data",
  Fail: "entry",
  Wait: "identity",
  Pass: "other",
  Parallel: "identity",
  Map: "identity",
};

/** The stats of the interval a timed node is the end of, or null. A node with two (the poll) shows the slower one. */
export function primaryTiming(node: PipelineNode): PipelineTiming | null {
  let best: PipelineTiming | null = null;
  for (const entry of node.timing) if (!best || entry.stats.median > best.stats.median) best = entry;
  return best;
}

/** The figure a node is coloured by in a mode. null means the node has no value (drawn neutral). */
export function nodeValue(node: PipelineNode, mode: ColorBy): number | null {
  if (mode === "median") return primaryTiming(node)?.stats.median ?? null;
  if (mode === "runs") return node.runs;
  return null;
}

export interface HeatScale {
  /** 0 for no value, else 1 to 5. */
  level: (value: number | null) => number;
  /** One entry per level, the range of values it covers. */
  ranges: { level: number; from: number; to: number }[];
  max: number;
}

/** Five steps over the values: seconds use a log-like scale (a poll takes minutes, a queue seconds), counts a linear one. */
export function heatScale(values: (number | null)[], mode: ColorBy): HeatScale {
  const top = Math.max(0, ...values.filter((value): value is number => value !== null));
  const unit = mode === "median" ? scaleSymlog().constant(1).domain([0, top || 1]).range([0, 1]) : null;
  const fraction = (value: number): number => (top <= 0 ? 0 : unit ? unit(value) : value / top);
  const back = (f: number): number => (unit ? unit.invert(f) : f * top);
  return {
    max: top,
    level: (value) => (value === null || value <= 0 ? 0 : Math.min(5, 1 + Math.floor(fraction(value) * 5 - 1e-9))),
    ranges: [1, 2, 3, 4, 5].map((level) => ({ level, from: back((level - 1) / 5), to: back(level / 5) })),
  };
}

export function formatRange(mode: ColorBy, from: number, to: number): string {
  if (mode === "median") return `${formatDuration(from)} to ${formatDuration(to)}`;
  return `${Math.round(from)} to ${Math.round(to)} runs`;
}

/** The retry policy as a sentence. */
export function retryText(retry: NonNullable<PipelineNode["retry"]>[number]): string {
  const bits = [
    retry.max_attempts !== null ? `${retry.max_attempts} attempts` : null,
    retry.interval_s !== null ? `first retry after ${retry.interval_s} s` : null,
    retry.backoff_rate !== null ? `backoff x${retry.backoff_rate}` : null,
  ].filter(Boolean);
  return bits.join(", ");
}

/** What the node face prints on its second line. */
export function faceTiming(node: PipelineNode): string {
  const entry = primaryTiming(node);
  if (!entry) return "not timed separately";
  const { median, p95, n } = entry.stats;
  return `${entry.interval} median ${formatDuration(median)}, p95 ${formatDuration(p95)}, n ${n}`;
}

/** The edges and nodes next to a node: it, its neighbours, and the edges between them and it. */
export function neighbourhood(id: string, edges: PipelineEdge[]): { nodes: Set<string>; edges: Set<string> } {
  const nodes = new Set([id]);
  const picked = new Set<string>();
  for (const edge of edges) {
    if (edge.src === id || edge.dst === id) {
      picked.add(edge.id);
      nodes.add(edge.src);
      nodes.add(edge.dst);
    }
  }
  return { nodes, edges: picked };
}

/** Edges whose kind is switched on and whose two ends are both kept. */
export function visibleEdges(edges: PipelineEdge[], kindsOff: ReadonlySet<string>): PipelineEdge[] {
  return edges.filter((edge) => !kindsOff.has(edge.kind));
}

/** A label broken at spaces into lines of at most `max` characters (a longer word is cut). */
export function wrapLabel(text: string, max: number): { lines: number; chars: number } {
  const lines: string[] = [];
  let current = "";
  for (const word of text.split(" ")) {
    let rest = word;
    while (rest.length > max) {
      if (current) {
        lines.push(current);
        current = "";
      }
      lines.push(rest.slice(0, max));
      rest = rest.slice(max);
    }
    if (current === "") current = rest;
    else if (current.length + 1 + rest.length <= max) current += ` ${rest}`;
    else {
      lines.push(current);
      current = rest;
    }
  }
  if (current) lines.push(current);
  return { lines: Math.max(1, lines.length), chars: Math.max(1, ...lines.map((line) => line.length)) };
}
