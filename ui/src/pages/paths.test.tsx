import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { FIXTURE_PATH, fixtures, renderApp, stubApi } from "../test/render";
import { waterfallSteps } from "./PathDetail";

const HOSTILE = "<img src=x onerror=window.__pwn=1>";

function table(id: string): HTMLElement {
  const found = document.querySelector<HTMLElement>(`[data-table="${id}"]`);
  if (!found) throw new Error(`no table ${id}`);
  return found;
}
const rowsOf = (id: string) => [...table(id).querySelectorAll<HTMLElement>("tbody tr[data-row]")];
const count = (selector: string) => document.querySelectorAll(selector).length;

async function graphReady(id: string) {
  await waitFor(() => expect(document.querySelector(`[data-graph-id="${id}"]`)).not.toBeNull());
  await waitFor(() => expect(count(`[data-graph-id="${id}"] .react-flow__node`)).toBeGreaterThan(0));
}

beforeEach(() => stubApi());

describe("Attack paths", () => {
  it("draws every node and edge of the merged graph, with the detail panel and filters", async () => {
    renderApp("/paths?scan=vuln");
    await graphReady("merged");
    const g = fixtures.graph;
    expect(count('[data-graph-id="merged"] .react-flow__node')).toBe(g.nodes.length);
    expect(count('[data-graph-id="merged"] .react-flow__edge')).toBe(g.edges.length);
    const stage = document.querySelector('[data-graph-id="merged"]');
    expect(stage?.getAttribute("data-nodes")).toBe(String(g.nodes.length));
    expect(stage?.getAttribute("data-edges")).toBe(String(g.edges.length));
    // every cut edge is drawn as cut
    expect(count('[data-graph-id="merged"] .pt-edge[data-status="cut"]')).toBe(g.counts.cut_edges);
    // the toolbar has the controls
    for (const name of ["Search nodes", "Highlight path"]) expect(screen.getByLabelText(name)).toBeInTheDocument();
    expect(screen.getByText(/Showing/)).toHaveTextContent(`${g.nodes.length} of ${g.nodes.length} nodes`);
  });

  it("a search and a kind chip change how many nodes are drawn", async () => {
    renderApp("/paths?scan=vuln");
    await graphReady("merged");
    const g = fixtures.graph;
    fireEvent.change(screen.getByLabelText("Search nodes"), { target: { value: "s3" } });
    const matching = g.nodes.filter((n) => `${n.id} ${n.label} ${n.type} ${n.kind}`.toLowerCase().includes("s3")).length;
    await waitFor(() => expect(count('[data-graph-id="merged"] .react-flow__node')).toBe(matching));
    fireEvent.change(screen.getByLabelText("Search nodes"), { target: { value: "" } });
    await waitFor(() => expect(count('[data-graph-id="merged"] .react-flow__node')).toBe(g.nodes.length));
    const kind = Object.keys(g.counts.node_kinds)[0] as string;
    fireEvent.click(document.querySelector(`[data-chips="kind"] [data-chip="${kind}"]`) as HTMLElement);
    await waitFor(() =>
      expect(count('[data-graph-id="merged"] .react-flow__node')).toBe(g.nodes.length - (g.counts.node_kinds as Record<string, number>)[kind]!),
    );
  });

  it("clicking a node marks the paths through it and fills the detail panel", async () => {
    renderApp("/paths?scan=vuln");
    await graphReady("merged");
    const g = fixtures.graph;
    const node = g.nodes.find((n) => n.path_ids.length > 1)!;
    fireEvent.click(document.querySelector(`.react-flow__node[data-id="${CSS.escape(node.id)}"]`) as HTMLElement);
    const wanted = new Set(g.paths.filter((p) => node.path_ids.includes(p.id)).flatMap((p) => p.nodes));
    await waitFor(() => expect(count('.pt-node[data-state="highlight"]')).toBe(wanted.size));
    const panel = document.querySelector('[data-panel="graph-detail"]') as HTMLElement;
    expect(panel.getAttribute("data-selected-kind")).toBe("node");
    expect(within(panel).getAllByText(node.id).length).toBeGreaterThan(0);
    expect(within(panel).getByText(/Lab answer-key tag \(read-only\)/)).toBeInTheDocument();
  });

  it("clicking an edge shows every attribute it has", async () => {
    renderApp("/paths?scan=vuln");
    await graphReady("merged");
    const edge = fixtures.graph.edges[0]!;
    fireEvent.click(document.querySelector(`.react-flow__edge[data-id="${edge.id}"]`) as HTMLElement);
    const panel = (await waitFor(() => {
      const found = document.querySelector('[data-panel="graph-detail"][data-selected-kind="edge"]');
      expect(found).not.toBeNull();
      return found;
    })) as HTMLElement;
    for (const key of Object.keys(edge.attrs)) expect(panel.querySelector(`[data-attr="${key}"]`)).not.toBeNull();
    expect(within(panel).getByText(/Fix cost/)).toBeInTheDocument();
    expect(panel.querySelector('[data-technique]')).not.toBeNull();
  });

  it("shows the account graph with can-become switched on or off by its chip", async () => {
    renderApp("/paths?scan=vuln&tab=account");
    await graphReady("account");
    const a = fixtures.accountGraph;
    expect(count('[data-graph-id="account"] .react-flow__node')).toBe(a.nodes.length);
    // 89 edges in the demo: under 300, so everything is on
    expect(count('[data-graph-id="account"] .react-flow__edge')).toBe(a.edges.length);
    fireEvent.click(document.querySelector('[data-chips="edge-type"] [data-chip="can-become"]') as HTMLElement);
    await waitFor(() =>
      expect(count('[data-graph-id="account"] .react-flow__edge')).toBe(a.edges.length - (a.counts.edge_types as Record<string, number>)["can-become"]!),
    );
    expect(count('[data-graph-id="account"] .react-flow__node')).toBe(a.nodes.length);
  });

  it("hides can-become at the start when the scan has more than 300 edges", async () => {
    const a = fixtures.accountGraph;
    const copies = Array.from({ length: 5 }, (_, i) => a.edges.map((e) => ({ ...e, id: `${e.id}-${i}` }))).flat();
    stubApi({ "/api/scans/vuln/account-graph": { ...a, edges: copies } });
    renderApp("/paths?scan=vuln&tab=account");
    await graphReady("account");
    const shown = count('[data-graph-id="account"] .react-flow__edge');
    const withoutBecome = copies.filter((e) => e.type !== "can-become").length;
    expect(copies.length).toBeGreaterThan(300);
    expect(shown).toBe(withoutBecome);
  });

  it("lists every path in the ranked table with the factors and the filters", async () => {
    renderApp("/paths?scan=vuln&tab=list");
    await screen.findByRole("heading", { name: "Attack paths" });
    await waitFor(() => expect(document.querySelector('[data-table="paths"]')).not.toBeNull());
    expect(table("paths").getAttribute("data-total")).toBe(String(fixtures.paths.rows.length));
    for (const col of ["rank", "route", "score", "band", "hops", "conditional", "entry", "target", "E", "I", "A", "T", "O", "cheapest_fix", "planted", "techniques"]) {
      expect(table("paths").querySelector(`thead th[data-col="${col}"]`)).not.toBeNull();
    }
    // Recharts draws no shapes in jsdom (no layout); the browser check counts the dots
    expect(document.querySelector('[data-chart="scatter"]')?.getAttribute("data-points")).toBe(String(fixtures.paths.rows.length));
    expect(count('[data-chart="bars"]')).toBeGreaterThanOrEqual(2);
    const band = fixtures.paths.rows[0]!.band;
    fireEvent.change(screen.getByLabelText("Band"), { target: { value: band } });
    await waitFor(() => expect(table("paths").getAttribute("data-filtered")).toBe(String(fixtures.paths.rows.filter((r) => r.band === band).length)));
  });

  it("opens the list when the Overview links with a band", async () => {
    renderApp("/paths?scan=vuln&band=high");
    await waitFor(() => expect(document.querySelector('[data-table="paths"]')).not.toBeNull());
    expect(table("paths").getAttribute("data-filtered")).toBe(String(fixtures.paths.rows.filter((r) => r.band === "high").length));
  });
});

describe("one path", () => {
  it("shows the header, the chain graph, and the buttons to Provenance and Verification", async () => {
    renderApp(`/paths/${FIXTURE_PATH}?scan=vuln`);
    await graphReady("chain");
    const d = fixtures.pathDetail;
    expect(count('[data-graph-id="chain"] .react-flow__node')).toBe(d.chain.nodes.length);
    expect(count('[data-graph-id="chain"] .react-flow__edge')).toBe(d.chain.edges.length);
    expect(document.querySelector('[data-action="provenance"]')?.getAttribute("href")).toContain(`path=${FIXTURE_PATH}`);
    expect(document.querySelector('[data-action="verification"]')?.getAttribute("href")).toContain(`path=${FIXTURE_PATH}`);
  });

  it("the score tab shows all five factors, the formula and the waterfall", async () => {
    renderApp(`/paths/${FIXTURE_PATH}?scan=vuln&tab=score`);
    await waitFor(() => expect(document.querySelector('[data-chart="waterfall"]')).not.toBeNull());
    for (const f of ["E", "I", "A", "T", "O"]) expect(document.querySelector(`[data-metric="factor-${f}"]`)).not.toBeNull();
    expect(document.querySelector(".code")).toHaveTextContent(fixtures.pathDetail.formula.replace(/\s+/g, " "));
    expect(document.querySelector('[data-chart="waterfall"]')?.getAttribute("data-bars")).toBe(String(fixtures.pathDetail.score_steps.length + 1));
    expect(table("factors").getAttribute("data-total")).toBe("5");
  });

  it("the edges tab has a row for every edge and a column for every attribute", async () => {
    renderApp(`/paths/${FIXTURE_PATH}?scan=vuln&tab=edges`);
    await waitFor(() => expect(document.querySelector('[data-table="path-edges"]')).not.toBeNull());
    const d = fixtures.pathDetail;
    expect(rowsOf("path-edges")).toHaveLength(d.edges.length);
    const keys = new Set(d.edges.flatMap((e) => Object.keys(e.attrs)).filter((k) => k !== "fix" && k !== "fix_cost"));
    for (const key of keys) expect(table("path-edges").querySelector(`thead th[data-col="attr:${key}"]`)).not.toBeNull();
    fireEvent.click(rowsOf("path-edges")[0] as HTMLElement);
    await waitFor(() => expect(document.querySelector('[data-drawer-body="path-edge"]')).not.toBeNull());
  });

  it("the fix tab lists the cheapest cut and every technique with its assumption marker", async () => {
    renderApp(`/paths/${FIXTURE_PATH}?scan=vuln&tab=fix`);
    await waitFor(() => expect(document.querySelector('[data-list="path-techniques"]')).not.toBeNull());
    expect(rowsOf("cheapest-fix")).toHaveLength(fixtures.pathDetail.edges.filter((e) => e.in_cheapest_cut).length);
    const items = document.querySelectorAll('[data-list="path-techniques"] > li');
    expect(items).toHaveLength(fixtures.pathDetail.techniques.length);
  });

  it("waterfall steps start at the exposure and end at the score", () => {
    const steps = waterfallSteps(fixtures.pathDetail, "red");
    expect(steps[0]?.from).toBe(0);
    expect(steps.at(-1)?.to).toBe(fixtures.pathDetail.score);
    expect(steps.length).toBe(fixtures.pathDetail.score_steps.length + 1);
  });

  it("shows hostile text in a node as text", async () => {
    const hostile = {
      ...fixtures.graph,
      nodes: fixtures.graph.nodes.map((n, i) => (i === 0 ? { ...n, label: HOSTILE } : n)),
    };
    stubApi({ "/api/scans/vuln/graph": hostile });
    renderApp("/paths?scan=vuln");
    await graphReady("merged");
    expect(document.querySelectorAll("img")).toHaveLength(0);
    expect(document.body.textContent).toContain(HOSTILE);
    expect((window as unknown as { __pwn?: unknown }).__pwn).toBeUndefined();
  });
});

describe("Provenance", () => {
  it("shows every provenance field of every edge, the timeline and the three bars", async () => {
    renderApp(`/provenance?scan=vuln&path=${FIXTURE_PATH}`);
    await waitFor(() => expect(document.querySelector('[data-table="provenance"]')).not.toBeNull());
    const p = fixtures.provenance;
    expect(rowsOf("provenance")).toHaveLength(p.rows.length);
    for (const col of ["confidence", "evidence_source", "validated", "event_id", "event_name", "time", "actor", "source_ip", "user_agent", "origin", "drift", "reason"]) {
      expect(table("provenance").querySelector(`thead th[data-col="${col}"]`)).not.toBeNull();
    }
    expect(document.querySelector('[data-chart="timeline"]')?.getAttribute("data-lanes")).toBe(String(p.rows.length));
    expect(document.querySelector('[data-chart="timeline"]')?.getAttribute("data-markers")).toBe(String(p.timeline.length));
    expect(document.querySelectorAll('[data-chart="bars"]')).toHaveLength(3);
    expect(document.querySelector('[data-metric="drift"]')).not.toBeNull();
  });

  it("says so when the workspace has no provenance file", async () => {
    stubApi({
      [`/api/scans/vuln/paths/${FIXTURE_PATH}/provenance`]: {
        ...fixtures.provenance,
        available: false,
        reason: "no provenance/vuln.json in the workspace",
        timeline: [],
        birth_time: null,
        completing_edge: null,
        confidence: { unknown: 4 },
      },
    });
    renderApp(`/provenance?scan=vuln&path=${FIXTURE_PATH}`);
    await waitFor(() => expect(document.querySelector('[data-provenance="missing"]')).not.toBeNull());
    expect(screen.getByText(/no provenance\/vuln.json in the workspace/)).toBeInTheDocument();
  });

  it("uses the top path when none is chosen", async () => {
    stubApi({ [`/api/scans/vuln/paths/${fixtures.paths.rows[0]!.path_id}/provenance`]: fixtures.provenance });
    renderApp("/provenance?scan=vuln");
    await waitFor(() => expect(document.querySelector('[data-table="provenance"]')).not.toBeNull());
    await waitFor(() => expect((screen.getByTestId("path-select") as HTMLSelectElement).value).toBe(fixtures.paths.rows[0]!.path_id));
  });
});

describe("Verification", () => {
  it("shows a card for every check V0 to V6 with its status and reason", async () => {
    renderApp(`/verification?scan=vuln&path=${FIXTURE_PATH}`);
    await waitFor(() => expect(document.querySelector('[data-list="checks"]')).not.toBeNull());
    const v = fixtures.verification;
    const cards = [...document.querySelectorAll<HTMLElement>("[data-check]")];
    expect(cards.map((c) => c.getAttribute("data-check"))).toEqual(["V0", "V1", "V2", "V3", "V4", "V5", "V6"]);
    for (const check of v.checks) {
      const card = document.querySelector(`[data-check="${check.id}"]`) as HTMLElement;
      expect(card.getAttribute("data-status")).toBe(check.status);
      expect(card.textContent).toContain(check.reason);
    }
    expect(document.querySelector('[data-metric="checks"] .metric-value')?.textContent).toBe(`${v.summary.checks_passed} of ${v.summary.checks_total}`);
    expect(document.querySelector('[data-metric="replay"] .metric-value')?.textContent).toBe(v.summary.replay_allowed);
    expect(document.querySelector('[data-metric="candidates"] .metric-value')?.textContent).toBe(String(v.summary.candidates_tried));
    expect(document.querySelector('[data-banner="offline"]')?.textContent).toContain("V6");
  });

  it("draws the path before and after, with removed edges kept and marked", async () => {
    renderApp(`/verification?scan=vuln&path=${FIXTURE_PATH}`);
    await graphReady("before");
    await graphReady("after");
    const v = fixtures.verification;
    expect(count('[data-graph-id="before"] .react-flow__edge')).toBe(v.before.edges.length);
    expect(count('[data-graph-id="after"] .react-flow__edge')).toBe(v.after.edges.length);
    expect(count('[data-graph-id="after"] .pt-edge[data-status="removed"]')).toBe(v.summary.edges_removed);
    expect(count('[data-graph-id="before"] .pt-edge[data-status="removed"]')).toBe(0);
  });

  it("shows the patch operations, the diff, the candidates and the download link", async () => {
    renderApp(`/verification?scan=vuln&path=${FIXTURE_PATH}`);
    await waitFor(() => expect(document.querySelector('[data-table="patch-ops"]')).not.toBeNull());
    const v = fixtures.verification;
    expect(rowsOf("patch-ops")).toHaveLength(v.patch_ops.length);
    expect(rowsOf("tried")).toHaveLength(v.tried.length);
    expect(document.querySelector('[data-diff="edges_removed"]')?.getAttribute("data-count")).toBe(String(v.diff.edges_removed.length));
    expect(document.querySelector('[data-diff="paths_removed"]')?.getAttribute("data-count")).toBe(String(v.diff.paths_removed.length));
    const link = document.querySelector('[data-action="download-bundle"]') as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe(`/api/scans/vuln/paths/${FIXTURE_PATH}/bundle.zip`);
  });

  it("offers no download and says why when no patch passed", async () => {
    stubApi({
      [`/api/scans/vuln/paths/${FIXTURE_PATH}/verification`]: {
        ...fixtures.verification,
        verified: false,
        patch: null,
        patch_ops: [],
        summary: { ...fixtures.verification.summary, verified: false },
      },
    });
    renderApp(`/verification?scan=vuln&path=${FIXTURE_PATH}`);
    await waitFor(() => expect(screen.getByText("No verified patch")).toBeInTheDocument());
    expect(document.querySelector('[data-action="download-bundle"]')).toBeNull();
  });
});
