import { ReactFlowProvider, useReactFlow } from "@xyflow/react";
import { useMemo, useState } from "react";
import type { AutoResponse, PipelineEdge, PipelineNode, RunFull } from "../api/types";
import { Badge } from "../components/Badge";
import { SearchBox, ToggleChips } from "../components/controls";
import { Field, FieldList } from "../components/Drawer";
import { Text } from "../components/Text";
import { layoutGraph, type LayoutNodeInput } from "../graph/layout";
import { allTarget, flowTarget, useShowTarget, type ViewTarget } from "../graph/viewport";
import { formatDuration, formatNumber } from "../lib/format";
import { PipelineCanvas, type PipelineSelection } from "./PipelineCanvas";
import {
  EDGE_KINDS,
  KIND_OF_TYPE,
  faceTiming,
  formatRange,
  heatScale,
  neighbourhood,
  nodeValue,
  retryText,
  visibleEdges,
  wrapLabel,
  type ColorBy,
} from "./model";
import { FRONT_DELIVERY, routeHighlight, runFace, type RunFace } from "./runMode";
import { RunStrip } from "./RunStrip";

const CHAR_PX = 6.3;
const WRAP_CHARS = 20;
/** Catch edges (21 of them, most to the two failure states) are off at first: with them the picture is a tangle. */
const INITIAL_OFF = ["catch"];
const MODES: { id: ColorBy; label: string; help: string }[] = [
  { id: "type", label: "State type", help: "Colour by what kind of state it is." },
  { id: "median", label: "Median time", help: "Colour by the median time of the interval the node ends. States inside an interval have no time of their own and stay grey." },
  { id: "runs", label: "Run count", help: "Colour by how many runs went through the state." },
];

function metaWidth(node: PipelineNode): number {
  const line = Math.max(faceTiming(node).length, `${node.type} ${node.runs} runs`.length + 4);
  return Math.ceil(line * CHAR_PX) + 12;
}

/** Runs that went through a node: a state is on the run's inferred path; a front node by how the event arrived. */
export function runsThrough(node: PipelineNode, runs: RunFull[]): RunFull[] {
  if (node.group === "state") return runs.filter((run) => run.state_path.includes(node.id));
  const delivery = FRONT_DELIVERY[node.id];
  return delivery ? runs.filter((run) => run.delivery === delivery) : [];
}

function StatsTable({ node }: { node: PipelineNode }) {
  const rows = node.timing.length > 0 ? node.timing.map((t) => ({ ...t, key: `${t.interval}-${t.delivery}` })) : [];
  if (rows.length === 0) return null;
  return (
    <table className="attr-table attr-table-wide" data-attr-table="timing" aria-label="Timing of this node">
      <thead>
        <tr>
          <th scope="col">Interval</th>
          <th scope="col">Delivery</th>
          <th scope="col" className="num">n</th>
          <th scope="col" className="num">Median</th>
          <th scope="col" className="num">p95</th>
          <th scope="col" className="num">Mean</th>
          <th scope="col" className="num">Min</th>
          <th scope="col" className="num">Max</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key} data-timing={row.key}>
            <th scope="row"><Text value={row.interval} /></th>
            <td><Text value={row.delivery} /></td>
            <td className="num">{row.stats.n}</td>
            <td className="num">{formatDuration(row.stats.median)}</td>
            <td className="num">{formatDuration(row.stats.p95)}</td>
            <td className="num">{formatDuration(row.stats.mean)}</td>
            <td className="num">{formatDuration(row.stats.min)}</td>
            <td className="num">{formatDuration(row.stats.max)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function NodePanel({
  node,
  runs,
  face,
  shownRun,
  onJump,
  onOpenRun,
  onClose,
}: {
  node: PipelineNode;
  runs: RunFull[];
  /** What the shown run did at this node, when the diagram shows one run. */
  face: RunFace | null;
  shownRun: RunFull | null;
  onJump: (id: string) => void;
  onOpenRun: (id: string) => void;
  onClose: () => void;
}) {
  const through = runsThrough(node, runs);
  const jump = (id: string | null) =>
    id ? (
      <button type="button" className="link-button mono" onClick={() => onJump(id)}>
        {id}
      </button>
    ) : (
      <span className="text-empty">none</span>
    );
  return (
    <aside className="graph-detail pt-panel" data-panel="pipeline-detail" data-selected-kind="node" data-selected-id={node.id} aria-label={`Details of ${node.label}`}>
      <header className="graph-detail-head">
        <div>
          <h3><Text value={node.label} /></h3>
          <div className="badge-row">
            <Badge tone="note">{node.type}</Badge>
            {node.start && <Badge tone="ok">start</Badge>}
            {node.end && <Badge tone="muted">end</Badge>}
            {node.timed ? <Badge tone="ok">timed</Badge> : <Badge tone="muted">not timed separately</Badge>}
          </div>
        </div>
        <button type="button" className="btn btn-small" onClick={onClose} aria-label="Close the details">
          Close
        </button>
      </header>
      <p data-field="comment">
        <Text value={node.comment} empty="No comment in the state machine definition." />
      </p>
      <FieldList>
        <Field label="Runs through it">{formatNumber(node.runs)} (worked out from each run's status)</Field>
        {node.function && <Field label="Lambda function"><Text value={node.function} mono /></Field>}
        {node.handler && <Field label="Handler"><Text value={node.handler} mono /></Field>}
        {node.timeout_s != null && <Field label="Timeout">{node.timeout_s} s</Field>}
        {node.memory_mb != null && <Field label="Memory">{node.memory_mb} MB</Field>}
        {node.wait_for_callback && <Field label="Waits for">a callback with a task token (a person's answer)</Field>}
        {node.wait_timeout_s != null && <Field label="Wait limit">{node.wait_timeout_s} s, then Catch takes over</Field>}
        <Field label="Next">{jump(node.next)}</Field>
        {node.default && <Field label="Default branch">{jump(node.default)}</Field>}
      </FieldList>
      {(node.choices?.length ?? 0) > 0 && (
        <section data-section="choices">
          <h3>Choices</h3>
          <ul className="plain-list">
            {node.choices?.map((choice) => (
              <li key={`${choice.condition}-${choice.next}`}>
                <Text value={choice.condition} mono /> {"\u2192"} {jump(choice.next)}
              </li>
            ))}
          </ul>
        </section>
      )}
      <section data-section="retry">
        <h3>Retry policy</h3>
        {(node.retry?.length ?? 0) === 0 ? (
          <p className="muted">No retry: a failure goes straight to Catch.</p>
        ) : (
          <ul className="plain-list">
            {node.retry?.map((retry, index) => (
              <li key={index}>
                On <Text value={retry.errors.join(", ")} mono />: {retryText(retry)}.
              </li>
            ))}
          </ul>
        )}
      </section>
      <section data-section="catch">
        <h3>Catch</h3>
        {(node.catch?.length ?? 0) === 0 ? (
          <p className="muted">No Catch.</p>
        ) : (
          <ul className="plain-list">
            {node.catch?.map((item, index) => (
              <li key={index}>
                <Text value={item.errors.join(", ")} mono /> {"\u2192"} {jump(item.next)}
                {item.result_path ? <> (error saved at <Text value={item.result_path} mono />)</> : null}
              </li>
            ))}
          </ul>
        )}
      </section>
      {face && shownRun && (
        <section data-section="this-run">
          <h3>
            This run (<Text value={shownRun.run_id} mono />)
          </h3>
          <p data-field="run-face">
            {face.reached ? (
              <>
                The run went through this state. Time: <strong>{face.text}</strong>.
              </>
            ) : (
              <>The run did not reach this state (worked out from its status).</>
            )}
          </p>
        </section>
      )}
      <section data-section="timing">
        <h3>Time</h3>
        {node.timed ? (
          <StatsTable node={node} />
        ) : (
          <p data-field="untimed">
            <strong>Not timed separately.</strong> The plane records five times per run, not one per state.
            {node.within ? (
              <>
                {" "}
                This state lies inside the interval <strong>{node.within.interval}</strong> ({node.within.text}), which took a median of {formatDuration(node.within.stats.median)} (p95{" "}
                {formatDuration(node.within.stats.p95)}, n {node.within.stats.n}) for the runs that reached it.
              </>
            ) : null}
          </p>
        )}
      </section>
      <section data-section="runs">
        <h3>Runs through this state ({through.length})</h3>
        {through.length === 0 ? (
          <p className="muted">No run went through this state.</p>
        ) : (
          <ul className="chips run-chips">
            {through.slice(0, 40).map((run) => (
              <li key={run.run_id}>
                <button type="button" className="chip" onClick={() => onOpenRun(run.run_id)} data-run-chip={run.run_id}>
                  <Text value={run.run_id} mono />
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </aside>
  );
}

function EdgePanel({ edge, onJump, onClose }: { edge: PipelineEdge; onJump: (id: string) => void; onClose: () => void }) {
  const kind = EDGE_KINDS.find((k) => k.kind === edge.kind);
  return (
    <aside className="graph-detail pt-panel" data-panel="pipeline-detail" data-selected-kind="edge" data-selected-id={edge.id} aria-label="Details of the edge">
      <header className="graph-detail-head">
        <div>
          <h3>{kind?.label ?? edge.kind} edge</h3>
        </div>
        <button type="button" className="btn btn-small" onClick={onClose} aria-label="Close the details">
          Close
        </button>
      </header>
      <p>{kind?.help}</p>
      <FieldList>
        <Field label="From">
          <button type="button" className="link-button mono" onClick={() => onJump(edge.src)}>{edge.src}</button>
        </Field>
        <Field label="To">
          <button type="button" className="link-button mono" onClick={() => onJump(edge.dst)}>{edge.dst}</button>
        </Field>
        <Field label="Label"><Text value={edge.label} mono empty="none" /></Field>
      </FieldList>
    </aside>
  );
}

function Legend({ mode, scale, hasValues }: { mode: ColorBy; scale: ReturnType<typeof heatScale>; hasValues: boolean }) {
  if (mode === "type") {
    const types = [...new Set(Object.keys(KIND_OF_TYPE))];
    return (
      <ul className="legend" aria-label="Colour key" data-legend-mode="type">
        {types.map((type) => (
          <li key={type} data-legend={type}>
            <span className="legend-btn">
              <span className="swatch" style={{ background: `var(--kind-${KIND_OF_TYPE[type]})` }} aria-hidden="true" />
              <span className="legend-label">{type}</span>
            </span>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <ul className="legend" aria-label="Colour key" data-legend-mode={mode}>
      {hasValues ? (
        scale.ranges.map((range) => (
          <li key={range.level} data-legend={`heat-${range.level}`}>
            <span className="legend-btn">
              <span className="swatch" style={{ background: `var(--heat-${range.level})` }} aria-hidden="true" />
              <span className="legend-label">{formatRange(mode, range.from, range.to)}</span>
            </span>
          </li>
        ))
      ) : (
        <li>
          <span className="legend-btn">
            <span className="legend-label">No node has a value in this mode.</span>
          </span>
        </li>
      )}
      <li data-legend="none">
        <span className="legend-btn">
          <span className="swatch swatch-none" aria-hidden="true" />
          <span className="legend-label">{mode === "median" ? "not timed separately" : "no run"}</span>
        </span>
      </li>
    </ul>
  );
}

function Zoom100({ focus, label }: { focus: { x: number; y: number } | null; label: string }) {
  const { setCenter } = useReactFlow();
  return (
    <button
      type="button"
      className="btn btn-small"
      data-action="zoom-100"
      title={`Zoom to 100% on ${label}, where every label is 13 px`}
      disabled={focus === null}
      onClick={() => focus && void Promise.resolve(setCenter(focus.x, focus.y, { zoom: 1, duration: 200 })).catch(() => undefined)}
    >
      100% on {label}
    </button>
  );
}

function ViewButtons({ whole, first }: { whole: ViewTarget; first: ViewTarget }) {
  const show = useShowTarget();
  return (
    <>
      <button type="button" className="btn btn-small" data-action="fit" title="Show the whole pipeline, however small the text gets" onClick={() => show(whole, 200)}>
        Fit all
      </button>
      <button type="button" className="btn btn-small" data-action="start-view" title="Back to the opening view: the start of the flow, with text at least 9 px" onClick={() => show(first, 200)}>
        Start of flow
      </button>
    </>
  );
}

export function PipelineView({
  pipeline,
  runs,
  onOpenRun,
  shownRun,
  onShowRun,
}: {
  pipeline: AutoResponse["pipeline"];
  runs: RunFull[];
  onOpenRun: (id: string) => void;
  /** The run the diagram shows on its own, or null for the medians of all runs. */
  shownRun: RunFull | null;
  onShowRun: (id: string | null) => void;
}) {
  const [mode, setMode] = useState<ColorBy>("type");
  const [kindsOff, setKindsOff] = useState<Set<string>>(() => new Set(INITIAL_OFF));
  const [minimap, setMinimap] = useState(false);
  const [search, setSearch] = useState("");
  const [direction, setDirection] = useState<"TB" | "LR">("TB");
  const [selection, setSelection] = useState<PipelineSelection | null>(null);
  const edges = useMemo(() => visibleEdges(pipeline.edges, kindsOff), [pipeline.edges, kindsOff]);
  const layout = useMemo(() => {
    const inputs: LayoutNodeInput[] = pipeline.nodes.map((node) => ({ id: node.id, label: node.label, metaWidth: metaWidth(node), counts: true, wrap: wrapLabel(node.label, WRAP_CHARS) }));
    return layoutGraph(
      inputs,
      edges.map((edge) => ({ id: edge.id, src: edge.src, dst: edge.dst, label: edge.label })),
      { direction },
    );
  }, [pipeline.nodes, edges, direction]);
  const scale = useMemo(() => heatScale(pipeline.nodes.map((node) => nodeValue(node, mode)), mode), [pipeline.nodes, mode]);
  const hasValues = scale.max > 0;
  const heat = useMemo(() => (node: PipelineNode) => scale.level(nodeValue(node, mode)), [scale, mode]);
  const matches = useMemo(() => {
    const text = search.trim().toLowerCase();
    if (!text) return null;
    return new Set(
      pipeline.nodes
        .filter((node) => `${node.id} ${node.label} ${node.type} ${node.function ?? ""} ${node.comment ?? ""}`.toLowerCase().includes(text))
        .map((node) => node.id),
    );
  }, [pipeline.nodes, search]);
  const faces = useMemo<ReadonlyMap<string, RunFace> | null>(
    () => (shownRun ? new Map(pipeline.nodes.map((node) => [node.id, runFace(node, shownRun)])) : null),
    [pipeline.nodes, shownRun],
  );
  const highlight = useMemo(() => {
    if (shownRun) {
      const route = routeHighlight(pipeline.nodes, pipeline.edges, shownRun);
      return matches ? { nodes: new Set([...route.nodes].filter((id) => matches.has(id))), edges: route.edges } : route;
    }
    if (selection?.kind === "node") return neighbourhood(selection.id, edges);
    if (selection?.kind === "edge") {
      const edge = edges.find((item) => item.id === selection.id);
      return edge ? { nodes: new Set([edge.src, edge.dst]), edges: new Set([edge.id]) } : null;
    }
    if (matches) {
      return { nodes: matches, edges: new Set(edges.filter((edge) => matches.has(edge.src) && matches.has(edge.dst)).map((edge) => edge.id)) };
    }
    return null;
  }, [shownRun, pipeline.nodes, pipeline.edges, selection, edges, matches]);
  const selectedNode = selection?.kind === "node" ? pipeline.nodes.find((node) => node.id === selection.id) : undefined;
  const selectedEdge = selection?.kind === "edge" ? pipeline.edges.find((edge) => edge.id === selection.id) : undefined;
  const focusBox = layout.nodes.get(selectedNode?.id ?? pipeline.start_at);
  const focus = focusBox ? { x: focusBox.x + focusBox.width / 2, y: focusBox.y + focusBox.height / 2 } : null;
  const firstView = useMemo(() => flowTarget(layout, pipeline.start_at, direction), [layout, pipeline.start_at, direction]);
  const wholeView = useMemo(() => allTarget(layout, true), [layout]);
  const hiddenRouteEdges = shownRun && highlight ? [...highlight.edges].filter((id) => !edges.some((edge) => edge.id === id)).length : 0;
  const timedCount = pipeline.nodes.filter((node) => node.timed).length;
  const fitKey = `${[...kindsOff].sort().join(",")}|${direction}|${layout.width}|${layout.height}`;
  const kindCounts = EDGE_KINDS.map((item) => ({ ...item, count: pipeline.edges.filter((edge) => edge.kind === item.kind).length }));
  return (
    <section className="pipeline" data-pipeline="true" data-color-by={mode}>
      <ReactFlowProvider>
        <div className="graph-toolbar">
          <div className="graph-toolbar-row">
            <div className="toggle-chips" role="group" aria-label="Colour by">
              <span className="toggle-label">Colour by</span>
              {MODES.map((item) => (
                <button key={item.id} type="button" className={`toggle-chip${mode === item.id ? " toggle-on" : ""}`} aria-pressed={mode === item.id} title={item.help} onClick={() => setMode(item.id)} data-color-by-button={item.id}>
                  {item.label}
                </button>
              ))}
            </div>
            <label className="select-filter" title="Show the medians of all runs, or the times and the route of one run">
              <span>Show</span>
              <select value={shownRun?.run_id ?? ""} onChange={(event) => onShowRun(event.target.value || null)} aria-label="Show" data-pipeline-control="run">
                <option value="">All runs (medians)</option>
                {runs.map((run) => (
                  <option key={run.run_id} value={run.run_id}>
                    {run.run_id} · {run.rule_id} · {run.status}
                  </option>
                ))}
              </select>
            </label>
            <SearchBox value={search} onChange={setSearch} label="Search states" placeholder="Search states" />
            <button type="button" className="btn btn-small" aria-pressed={direction === "LR"} onClick={() => setDirection(direction === "TB" ? "LR" : "TB")} data-action="direction" title="Lay the states out from top to bottom or from left to right">
              {direction === "TB" ? "Layout: top to bottom" : "Layout: left to right"}
            </button>
            <button type="button" className="btn btn-small" aria-pressed={minimap} onClick={() => setMinimap(!minimap)} data-action="minimap">
              Overview map
            </button>
            <ViewButtons whole={wholeView} first={firstView} />
            <Zoom100 focus={focus} label={selectedNode ? selectedNode.label : "the first state"} />
            <button type="button" className="btn btn-small" onClick={() => { setMode("type"); setKindsOff(new Set(INITIAL_OFF)); setSearch(""); setSelection(null); setMinimap(false); onShowRun(null); }} data-action="reset">
              Reset
            </button>
          </div>
          <div className="graph-toolbar-row">
            <ToggleChips
              label="Edges"
              options={kindCounts.map((item) => ({ value: item.kind, label: item.label, count: item.count }))}
              selected={new Set(EDGE_KINDS.map((item) => item.kind).filter((kind) => !kindsOff.has(kind)))}
              onToggle={(value) =>
                setKindsOff((previous) => {
                  const next = new Set(previous);
                  if (next.has(value)) next.delete(value);
                  else next.add(value);
                  return next;
                })
              }
            />
            <span className="graph-readout" data-pipeline-readout="true">
              Showing <strong>{pipeline.nodes.length}</strong> nodes ({pipeline.front_count} entry, {pipeline.state_count} states) and <strong>{edges.length}</strong> of{" "}
              {pipeline.edges.length} edges. {timedCount} nodes end a timed interval.
              {matches ? ` ${matches.size} match the search.` : ""}
            </span>
          </div>
          <p className="graph-help">Click a node or an edge for its comment, retry policy and timing. Drag to pan, Ctrl and scroll to zoom. Choice and Catch edges carry their condition or error as a label. Pick a run in Show to mark its route and print its own times on each state.{hiddenRouteEdges > 0 ? ` The route of this run uses ${hiddenRouteEdges} Catch edge${hiddenRouteEdges === 1 ? "" : "s"} that ${hiddenRouteEdges === 1 ? "is" : "are"} switched off: switch Catch on to see ${hiddenRouteEdges === 1 ? "it" : "them"}.` : ""}{kindsOff.has("catch") ? " Catch edges are switched off so the main flow stays readable: switch Catch on to see where each failure goes." : ""}</p>
        </div>
        {shownRun && <RunStrip run={shownRun} onClear={() => onShowRun(null)} />}
        <div className={`graph-main${selection ? " graph-main-split" : ""}`}>
          <div
            className="graph-stage"
            role="group"
            aria-label="Response pipeline"
            data-shown-run={shownRun?.run_id ?? ""}
            data-chart="graph"
            data-graph-id="pipeline"
            data-nodes={pipeline.nodes.length}
            data-edges={edges.length}
            data-total-nodes={pipeline.nodes.length}
            data-total-edges={pipeline.edges.length}
            data-render-all="true"
            data-color-by={mode}
          >
            <PipelineCanvas
              nodes={pipeline.nodes}
              edges={edges}
              layout={layout}
              mode={mode}
              heat={heat}
              faces={faces}
              highlight={highlight}
              selection={selection}
              height={direction === "TB" ? 900 : 640}
              fitKey={fitKey}
              firstView={firstView}
              minimap={minimap}
              onSelect={setSelection}
            />
          </div>
          {selectedNode && (
            <NodePanel
              node={selectedNode}
              runs={runs}
              face={faces?.get(selectedNode.id) ?? null}
              shownRun={shownRun}
              onJump={(id) => setSelection({ kind: "node", id })}
              onOpenRun={onOpenRun}
              onClose={() => setSelection(null)}
            />
          )}
          {selectedEdge && <EdgePanel edge={selectedEdge} onJump={(id) => setSelection({ kind: "node", id })} onClose={() => setSelection(null)} />}
        </div>
        <Legend mode={mode} scale={scale} hasValues={hasValues} />
        <p className="muted pipeline-note" data-note="untimed">
          <Badge tone="note">Note</Badge> <Text value={pipeline.untimed_note} />
        </p>
      </ReactFlowProvider>
    </section>
  );
}
