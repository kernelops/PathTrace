// Where a graph opens. A graph is first shown at a zoom where its text can be read (at least 9 px on screen),
// even when that means a large graph does not fit the window: the user pans, or presses "Fit all". The maths
// is a pure function so it can be tested without a browser.
import { useReactFlow, useViewportStore } from "@xyflow/react";
import { useCallback, useEffect, useRef } from "react";
import type { GraphEdgeItem, GraphNodeItem } from "../api/types";
import { boundsOf, type Box, type LayoutResult, type Point } from "./layout";
import { edgeKey } from "./model";

/** Node names are 13 px, so this zoom puts them at 9.1 px on screen. */
export const READABLE_ZOOM = 0.7;
/** The smallest zoom the toolbar's "Fit all" goes down to. */
export const FIT_ALL_MIN_ZOOM = 0.05;
export const MIN_TEXT_PX = 9;
/** Room kept around what is fitted, in screen pixels. */
const MARGIN = 24;

export interface ViewTarget {
  /** What must be seen: node boxes and edge-label boxes, in graph coordinates. */
  bounds: Box;
  /**
   * Where to centre when the content is larger than the window at the chosen zoom, per axis. An axis without
   * an anchor starts at the top (or left) edge of the bounds. Ignored on an axis where everything fits.
   */
  anchor?: Partial<Point>;
  minZoom: number;
  maxZoom: number;
}
export interface Size {
  width: number;
  height: number;
}
export interface ViewportValue {
  x: number;
  y: number;
  zoom: number;
}

function translate(origin: number, extent: number, anchor: number | undefined, zoom: number, room: number): number {
  const shown = extent * zoom;
  if (shown <= room - 2 * MARGIN) return (room - shown) / 2 - origin * zoom;
  if (anchor === undefined) return MARGIN - origin * zoom;
  const lowest = origin - MARGIN / zoom;
  const highest = origin + extent + MARGIN / zoom - room / zoom;
  const left = Math.min(Math.max(anchor - room / (2 * zoom), lowest), highest);
  return -left * zoom;
}

/** The viewport (offset and zoom) that shows `target` in a window of `size`. */
export function viewportFor(target: ViewTarget, size: Size): ViewportValue {
  const { bounds } = target;
  const fitX = bounds.width > 0 ? (size.width - 2 * MARGIN) / bounds.width : target.maxZoom;
  const fitY = bounds.height > 0 ? (size.height - 2 * MARGIN) / bounds.height : target.maxZoom;
  const zoom = Math.min(target.maxZoom, Math.max(target.minZoom, Math.min(fitX, fitY)));
  return {
    zoom,
    x: translate(bounds.x, bounds.width, target.anchor?.x, zoom, size.width),
    y: translate(bounds.y, bounds.height, target.anchor?.y, zoom, size.height),
  };
}

/** Every node box and, when labels are drawn, every edge-label box. */
export function allTarget(layout: LayoutResult, withLabels: boolean): ViewTarget {
  const boxes = [...layout.nodes.values()];
  if (withLabels) for (const route of layout.edges.values()) if (route.label) boxes.push(route.label);
  return { bounds: boundsOf(boxes), minZoom: FIT_ALL_MIN_ZOOM, maxZoom: 1 };
}

/**
 * The first view of an attack graph: the nodes on attack paths (all nodes when none is), with the labels of the
 * edges between them, at a readable zoom.
 */
export function pathTarget(
  nodes: GraphNodeItem[],
  edges: GraphEdgeItem[],
  layout: LayoutResult,
  withLabels: boolean,
): ViewTarget {
  const onPath = nodes.filter((node) => (node.paths ?? node.path_ids.length) > 0);
  const chosen = new Set((onPath.length > 0 ? onPath : nodes).map((node) => node.id));
  const boxes: Box[] = [];
  for (const id of chosen) {
    const box = layout.nodes.get(id);
    if (box) boxes.push(box);
  }
  if (withLabels) {
    for (const edge of edges) {
      const label = chosen.has(edge.src) && chosen.has(edge.dst) ? layout.edges.get(edgeKey(edge))?.label : null;
      if (label) boxes.push(label);
    }
  }
  return { bounds: boundsOf(boxes), minZoom: READABLE_ZOOM, maxZoom: 1 };
}

/**
 * The first view of the pipeline: everything, but not below the readable zoom. Where it does not fit, it is
 * centred across the flow on the first state and starts at the top (top to bottom) or the left (left to right).
 */
export function flowTarget(layout: LayoutResult, startId: string, direction: "TB" | "LR"): ViewTarget {
  const target = allTarget(layout, true);
  const start = layout.nodes.get(startId);
  const centre: Partial<Point> = start
    ? direction === "TB"
      ? { x: start.x + start.width / 2 }
      : { y: start.y + start.height / 2 }
    : {};
  return { ...target, minZoom: READABLE_ZOOM, anchor: centre };
}

/**
 * `show(target, duration)` moves the open graph to a target and says whether it could (it cannot while the
 * window has no size yet). The function never changes, so an effect that uses it runs only when asked to.
 */
export function useShowTarget(): (target: ViewTarget, duration?: number) => boolean {
  const { setViewport } = useReactFlow();
  const width = useViewportStore((state) => state.width);
  const height = useViewportStore((state) => state.height);
  const size = useRef<Size>({ width, height });
  useEffect(() => {
    size.current = { width, height };
  }, [width, height]);
  return useCallback(
    (target, duration = 0) => {
      const { width: w, height: h } = size.current;
      if (!(w > 0 && h > 0)) return false;
      void Promise.resolve(setViewport(viewportFor(target, { width: w, height: h }), { duration })).catch(() => undefined);
      return true;
    },
    [setViewport],
  );
}

/** Opens `target` once the window is measured, and again whenever `key` changes; never because the target moved. */
export function useFirstView(target: ViewTarget, key: string, show: (target: ViewTarget, duration?: number) => boolean): void {
  const latest = useRef(target);
  useEffect(() => {
    latest.current = target;
  }, [target]);
  useEffect(() => {
    let timer = 0;
    let tries = 0;
    const run = () => {
      if (!show(latest.current, 0) && tries < 30) {
        tries += 1;
        timer = window.setTimeout(run, 100);
      }
    };
    timer = window.setTimeout(run, 120);
    return () => window.clearTimeout(timer);
    // `key` is what asks for a new first view; `show` never changes.
  }, [key, show]);
}
