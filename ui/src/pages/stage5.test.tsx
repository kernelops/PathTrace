import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { fixtures, renderApp, requests, stubApi, type Reply } from "../test/render";

const PATCH_ID = "pt-86003668-01";
const count = (selector: string) => document.querySelectorAll(selector).length;
const table = (id: string) => {
  const found = document.querySelector<HTMLElement>(`[data-table="${id}"]`);
  if (!found) throw new Error(`no table ${id}`);
  return found;
};

function withExecutor(mfa: boolean) {
  return {
    ...fixtures.response,
    executor: {
      enabled: true,
      label: mfa ? "demo with MFA (changes nothing)" : "demo (changes nothing)",
      mfa_required: mfa,
      confirmation: mfa ? "mfa" : "patch_id",
      why_disabled: null,
      error: null,
      env_var: "PATHTRACE_EXECUTOR",
    },
    queue: fixtures.response.queue.map((run) => ({ ...run, approve_prompt: mfa ? `MFA code to apply ${PATCH_ID}` : `Type ${PATCH_ID} to confirm` })),
  };
}

const approve: Reply = (body) =>
  body.confirmation === PATCH_ID
    ? { status: 200, body: { ok: true, run_id: "run-2", status: "approved", run: fixtures.response.queue[0], log: ["approved run-2"] } }
    : { status: 422, body: { ok: false, error: `type the patch id ${PATCH_ID} to confirm` } };

describe("Response", () => {
  beforeEach(() => stubApi());

  it("lists every run and every statistic, with the executor banner saying why the buttons are off", async () => {
    renderApp("/response?scan=vuln");
    await waitFor(() => expect(document.querySelector('[data-table="runs"]')).not.toBeNull());
    expect(table("runs").getAttribute("data-total")).toBe(String(fixtures.response.runs.length));
    for (const id of ["mttd-median", "mttd-p95", "mttd-max", "mttd-n", "mttr-median", "mttr-p95", "mttr-max", "mttr-n"]) {
      expect(document.querySelector(`[data-metric="${id}"]`)).not.toBeNull();
    }
    expect(document.querySelector('[data-metric="mttd-n"]')?.textContent).toContain(String(fixtures.response.mttd.n));
    expect(count('[data-list="by-delivery"] tbody tr')).toBe(Object.keys(fixtures.response.by_delivery).length);
    expect(count('[data-list="by-mode"] tbody tr')).toBe(Object.keys(fixtures.response.by_mode).length);
    expect(count('[data-chart="distribution"]')).toBe(2);
    const banner = document.querySelector('[data-panel="executor"]') as HTMLElement;
    expect(banner.getAttribute("data-enabled")).toBe("false");
    expect(banner.textContent).toContain("No executor is connected");
  });

  it("disables Approve, Deny and Undo with no executor, and never sends a request when they are clicked", async () => {
    renderApp("/response?scan=vuln");
    const approveButton = await screen.findByRole("button", { name: "Approve and apply" });
    expect(approveButton).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deny" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Undo this change" })).toBeDisabled();
    fireEvent.click(approveButton);
    expect(requests.some((line) => line.startsWith("POST"))).toBe(false);
    expect(document.querySelector('[data-gate="approve"] [data-note="disabled"]')?.textContent).toContain("No executor");
  });

  it("asks for the patch id when the executor needs no MFA, shows the server's refusal, then applies once", async () => {
    stubApi({ "/api/response": withExecutor(false), "POST /api/response/runs/run-2/approve": approve });
    renderApp("/response?scan=vuln");
    const input = (await screen.findByLabelText(`Type ${PATCH_ID} to confirm`)) as HTMLInputElement;
    expect(input.type).toBe("text");
    expect(input.getAttribute("maxlength")).toBeNull();
    const button = screen.getByRole("button", { name: "Approve and apply" });
    expect(button).toBeEnabled();
    fireEvent.change(input, { target: { value: "pt-wrong" } });
    fireEvent.click(button);
    await waitFor(() => expect(document.querySelector('[data-gate-error="run-2"]')?.textContent).toContain(`type the patch id ${PATCH_ID} to confirm`));
    expect(document.querySelector('[data-panel="gate-notice"]')).toBeNull();
    fireEvent.change(input, { target: { value: PATCH_ID } });
    fireEvent.click(button);
    await waitFor(() => expect(document.querySelector('[data-panel="gate-notice"]')?.textContent).toContain("Approved run-2"));
    expect(requests.filter((line) => line === "POST /api/response/runs/run-2/approve")).toHaveLength(2);
  });

  it("asks for a six-digit code in a password field when the executor needs MFA, and keeps letters out of it", async () => {
    stubApi({ "/api/response": withExecutor(true) });
    renderApp("/response?scan=vuln");
    const input = (await screen.findByLabelText(`MFA code to apply ${PATCH_ID}`)) as HTMLInputElement;
    expect(input.type).toBe("password");
    expect(input.getAttribute("inputmode")).toBe("numeric");
    expect(input.maxLength).toBe(6);
    fireEvent.change(input, { target: { value: "12ab34" } });
    expect(input.value).toBe("1234");
    fireEvent.change(input, { target: { value: "1234567890" } });
    expect(input.value).toBe("123456");
  });

  it("checks the patch with the verifier through a read-only request", async () => {
    renderApp("/response?scan=vuln");
    fireEvent.click(await screen.findByRole("button", { name: "Check with verifier" }));
    await waitFor(() => expect(document.querySelector('[data-panel="verify-result"]')).not.toBeNull());
    expect(document.querySelector('[data-panel="verify-result"]')?.getAttribute("data-status")).toBe(fixtures.responseVerify.status);
    expect(count('[data-panel="verify-result"] [data-check]')).toBe(fixtures.responseVerify.checks.length);
    expect(requests).toContain("GET /api/response/runs/run-2/verify?scan=vuln");
    expect(requests.some((line) => line.startsWith("POST"))).toBe(false);
  });

  it("opens a run in a drawer with its fields and the waterfall", async () => {
    renderApp("/response?scan=vuln&open=run-2");
    await waitFor(() => expect(document.querySelector('[data-drawer-body="run"]')).not.toBeNull());
    const drawer = document.querySelector('[data-drawer-body="run"]') as HTMLElement;
    expect(within(drawer).getAllByText("run-2").length).toBeGreaterThan(0);
    expect(drawer.querySelectorAll("[data-interval]")).toHaveLength(4);
    expect(drawer.querySelector('[data-run-section="safeguards"]')).not.toBeNull();
  });
});

describe("Auto-response", () => {
  beforeEach(() => stubApi());

  it("draws one node per state plus the four entry nodes, and the edges of the kinds that are on", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count('[data-graph-id="pipeline"] .react-flow__node')).toBeGreaterThan(0));
    const p = fixtures.autoResponse.pipeline;
    expect(count('[data-graph-id="pipeline"] .react-flow__node')).toBe(p.nodes.length);
    expect(p.nodes.length).toBe(p.state_count + p.front_count);
    const shown = p.edges.filter((edge) => edge.kind !== "catch").length;
    expect(count('[data-graph-id="pipeline"] .react-flow__edge')).toBe(shown);
    fireEvent.click(document.querySelector('[role="group"][aria-label="Edges"] [data-chip="catch"]') as HTMLElement);
    await waitFor(() => expect(count('[data-graph-id="pipeline"] .react-flow__edge')).toBe(p.edges.length));
  });

  it("shows median, p95 and n on a timed node and 'not timed separately' on the others", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count(".pl-node")).toBeGreaterThan(0));
    const timed = fixtures.autoResponse.pipeline.nodes.filter((n) => n.timed);
    expect(timed.length).toBe(4);
    for (const node of timed) {
      const face = document.querySelector(`.pl-node[data-node="${node.id}"] [data-face="timing"]`) as HTMLElement;
      expect(face.textContent).toMatch(/median .+p95 .+n \d+/);
    }
    expect(count('.pl-node[data-timed="false"]')).toBe(fixtures.autoResponse.pipeline.nodes.length - timed.length);
    expect(document.querySelector('.pl-node[data-timed="false"] [data-face="timing"]')?.textContent).toBe("not timed separately");
  });

  it("opens a node with its retry policy and the interval it lies in", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count(".pl-node")).toBeGreaterThan(0));
    fireEvent.click(document.querySelector('.react-flow__node[data-id="Enrich"]') as HTMLElement);
    const panel = await waitFor(() => {
      const found = document.querySelector<HTMLElement>('[data-panel="pipeline-detail"][data-selected-id="Enrich"]');
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(panel.querySelector('[data-section="retry"]')?.textContent).toMatch(/attempts/);
    expect(panel.querySelector('[data-field="untimed"]')?.textContent).toContain("Not timed separately");
  });

  it("colours the nodes by median time and by run count", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count(".pl-node")).toBeGreaterThan(0));
    fireEvent.click(document.querySelector('[data-color-by-button="median"]') as HTMLElement);
    await waitFor(() => expect(document.querySelector('.pl-node[data-color-by="median"]')).not.toBeNull());
    expect(count('.pl-node[data-heat="0"]')).toBeGreaterThan(0);
    expect(count('.pl-node:not([data-heat="0"])')).toBe(4);
    fireEvent.click(document.querySelector('[data-color-by-button="runs"]') as HTMLElement);
    await waitFor(() => expect(document.querySelector('.pl-node[data-color-by="runs"]')).not.toBeNull());
    expect(count('.pl-node[data-heat="5"]')).toBeGreaterThan(0);
  });

  it("lists 20 rules and 10 Lambdas", async () => {
    renderApp("/auto-response?scan=vuln&tab=rules");
    await waitFor(() => expect(document.querySelector('[data-table="rules"]')).not.toBeNull());
    expect(table("rules").getAttribute("data-total")).toBe("20");
    expect(table("rules").querySelectorAll("tbody tr[data-row]")).toHaveLength(20);
    cleanup();
    renderApp("/auto-response?scan=vuln&tab=lambdas");
    await waitFor(() => expect(document.querySelector('[data-table="lambdas"]')).not.toBeNull());
    expect(table("lambdas").getAttribute("data-total")).toBe("10");
  });

  it("lists every run and opens one with its safeguards, state path and waterfall", async () => {
    renderApp("/auto-response?scan=vuln&tab=runs");
    await waitFor(() => expect(document.querySelector('[data-table="auto-runs"]')).not.toBeNull());
    expect(table("auto-runs").getAttribute("data-total")).toBe(String(fixtures.autoResponse.runs.length));
    fireEvent.click(table("auto-runs").querySelector('tr[data-row="run-4"]') as HTMLElement);
    await waitFor(() => expect(document.querySelector('[data-drawer-body="run"]')).not.toBeNull());
    const drawer = document.querySelector('[data-drawer-body="run"]') as HTMLElement;
    expect(drawer.querySelectorAll("[data-safeguard]")).toHaveLength(8);
    expect(drawer.querySelector("[data-state-path]")).not.toBeNull();
    expect(drawer.textContent).toContain("inferred from status");
    expect(drawer.querySelectorAll("[data-bar]").length).toBeGreaterThan(0);
  });

  it("splits MTTD and MTTR by delivery and by mode, and lists the safeguards and the queue read-only", async () => {
    renderApp("/auto-response?scan=vuln&tab=timing");
    await waitFor(() => expect(count('[data-chart="distribution"]')).toBe(4));
    expect(count(".dist-dot")).toBeGreaterThan(0);
    expect(count('[data-chart="runwaterfall"] [data-bar]')).toBe(4);
    cleanup();
    renderApp("/auto-response?scan=vuln&tab=safeguards");
    await waitFor(() => expect(document.querySelector('[data-list="safeguards"]')).not.toBeNull());
    expect(document.querySelectorAll('[data-list="safeguards"] tbody tr')).toHaveLength(fixtures.autoResponse.safeguards.items.length);
    cleanup();
    renderApp("/auto-response?scan=vuln&tab=queue");
    await waitFor(() => expect(document.querySelector('[data-panel="read-only"]')).not.toBeNull());
    expect(screen.queryByRole("button", { name: /approve and apply/i })).toBeNull();
    expect(document.querySelectorAll('[data-link="response"]').length).toBeGreaterThan(0);
  });
});

function expectedCells(): number {
  return fixtures.mitre.matrix
    .filter((column) => column.techniques.length > 0)
    .reduce((sum, column) => sum + column.techniques.length + column.techniques.reduce((n, t) => n + t.children.length, 0), 0);
}

describe("MITRE ATT&CK", () => {
  beforeEach(() => stubApi());

  it("draws a cell for every technique, 104 or more, once the sub-techniques are opened", async () => {
    renderApp("/mitre?scan=vuln");
    await waitFor(() => expect(document.querySelector("[data-matrix]")).not.toBeNull());
    expect(count("[data-technique-cell]")).toBeLessThan(expectedCells());
    fireEvent.click(document.querySelector('[data-action="expand-all"]') as HTMLElement);
    await waitFor(() => expect(count("[data-technique-cell]")).toBe(expectedCells()));
    expect(count("[data-technique-cell]")).toBeGreaterThanOrEqual(104);
    expect(document.querySelector("[data-matrix]")?.getAttribute("data-columns")).toBe("12");
    expect(document.querySelector('[data-note="empty-tactics"]')?.textContent).toContain("Reconnaissance");
  });

  it("highlights the technique of every detection rule, and only 20 techniques are covered", async () => {
    renderApp("/mitre?scan=vuln");
    await waitFor(() => expect(document.querySelector("[data-matrix]")).not.toBeNull());
    fireEvent.click(document.querySelector('[data-action="expand-all"]') as HTMLElement);
    await waitFor(() => expect(count("[data-technique-cell]")).toBe(expectedCells()));
    const rules = fixtures.autoResponse.rules;
    expect(rules).toHaveLength(20);
    for (const rule of rules) {
      const cell = document.querySelector(`[data-technique-cell="${rule.technique}"][data-covered="true"]`);
      expect(cell, `${rule.id} ${rule.technique}`).not.toBeNull();
      expect(cell?.getAttribute("data-sources")).toContain("rules");
    }
    const covered = new Set([...document.querySelectorAll<HTMLElement>('[data-technique-cell][data-covered="true"]')].map((el) => el.dataset.techniqueCell));
    expect(covered.size).toBe(fixtures.mitre.totals.covered);
  });

  it("shows the gap count of the payload and filters the matrix by evidence", async () => {
    renderApp("/mitre?scan=vuln");
    await waitFor(() => expect(document.querySelector('[data-metric="gaps"]')).not.toBeNull());
    expect(document.querySelector('[data-metric="gaps"]')?.textContent).toContain(String(fixtures.mitre.gaps.no_source.length));
    fireEvent.change(screen.getByLabelText("Coverage"), { target: { value: "gap" } });
    // a covered parent stays only to hold a sub-technique that is a gap, and is drawn dimmed
    await waitFor(() => expect(count('[data-technique-cell][data-covered="true"]:not([data-dim="true"])')).toBe(0));
    expect(count('[data-technique-cell][data-state="gap"]')).toBeGreaterThan(0);
  });

  it("opens a technique with its rules, planted paths, posture checks and where the evidence lives", async () => {
    renderApp("/mitre?scan=vuln");
    await waitFor(() => expect(document.querySelector('[data-technique-cell="T1190"]')).not.toBeNull());
    fireEvent.click(document.querySelector('[data-technique-cell="T1190"] .mx-main') as HTMLElement);
    const body = await waitFor(() => {
      const found = document.querySelector<HTMLElement>('[data-drawer-body="technique"]');
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    const detail = fixtures.mitreTechnique;
    expect(body.querySelector('[data-section="rules"]')?.textContent).toContain(detail.rules[0]?.id);
    expect(body.querySelectorAll('[data-section="planted"] [data-evidence]')).toHaveLength(detail.planted.length);
    expect(body.querySelectorAll('[data-section="checks"] [data-evidence]')).toHaveLength(detail.checks.length);
    expect(body.querySelector('[data-section="where"] [data-list="evidence-files"]')?.textContent).toContain("rules/detections/");
    expect(body.querySelector('[data-field="description"]')?.textContent).toBe(detail.description);
  });

  it("lists every mapping row with its source and the reason of each assumption", async () => {
    renderApp("/mitre?scan=vuln&tab=sources");
    await waitFor(() => expect(document.querySelector('[data-table="mapping-rows"]')).not.toBeNull());
    expect(table("mapping-rows").getAttribute("data-total")).toBe(String(fixtures.mitreSources.rows.length));
    expect(document.querySelector('[data-field="version"]')?.textContent).toBe(fixtures.mitre.source.version);
    expect(document.body.textContent).toContain(fixtures.mitre.source.sha256);
    expect(document.querySelector('[data-field="assumptions"]')?.textContent).toBe(String(fixtures.mitreSources.counts.assumptions));
    expect(fixtures.mitreSources.rows.filter((row) => row.assumption).every((row) => row.reason)).toBe(true);
  });
  it("says where the lines of the Sources table come from, so no two numbers answer one question", async () => {
    renderApp("/mitre?scan=vuln&tab=sources");
    await waitFor(() => expect(document.querySelector('[data-field="from-rules"]')).not.toBeNull());
    const rows = fixtures.mitreSources.rows;
    const fromRules = rows.filter((row) => row.table === "detections").length;
    expect(document.querySelector('[data-field="rows"]')?.textContent).toBe(String(rows.length));
    expect(document.querySelector('[data-field="from-rules"]')?.textContent).toBe(String(fromRules));
    expect(document.querySelector('[data-field="from-files"]')?.textContent).toBe(String(rows.length - fromRules));
    expect(document.body.textContent).toContain("Lines in the table below");
    expect(document.body.textContent).not.toContain("Mapping rows");
  });
  it("names the Overview tile for what it counts: items in the mapping files", async () => {
    renderApp("/mitre?scan=vuln");
    await waitFor(() => expect(document.querySelector('[data-metric="rows"]')).not.toBeNull());
    const tile = document.querySelector('[data-metric="rows"]');
    expect(tile?.textContent).toContain("Items in the mapping files");
    expect(tile?.textContent).toContain(`${fixtures.mitre.totals.mapping_entries} technique entries`);
  });
});
