import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { RunFull } from "../api/types";
import { fixtures, renderApp, stubApi } from "../test/render";

const HOSTILE = "<img src=x onerror=window.__pwn=1>";
const count = (selector: string) => document.querySelectorAll(selector).length;
const nodeCount = '[data-graph-id="pipeline"] .react-flow__node';
const runs = fixtures.autoResponse.runs as unknown as RunFull[];
const face = (id: string) => document.querySelector(`.pl-node[data-node="${id}"] [data-face="timing"]`)?.textContent ?? "";
const select = () => document.querySelector('[data-pipeline-control="run"]') as HTMLSelectElement;

describe("Auto-response: show this run on the pipeline", () => {
  beforeEach(() => stubApi());
  afterEach(() => cleanup());

  it("starts on the medians of all runs and offers every run", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count(nodeCount)).toBeGreaterThan(0));
    expect(count("[data-run-strip]")).toBe(0);
    expect(face("VerifyAction")).toMatch(/median .+p95/);
    expect(select().value).toBe("");
    expect([...select().options].map((option) => option.value)).toEqual(["", ...runs.map((run) => run.run_id)]);
  });

  it("switches one run on, prints its own times, marks its route and says what it did not reach", async () => {
    renderApp("/auto-response?scan=vuln");
    await waitFor(() => expect(count(nodeCount)).toBeGreaterThan(0));
    fireEvent.change(select(), { target: { value: "run-4" } });
    await waitFor(() => expect(count('[data-run-strip="run-4"]')).toBe(1));
    const run = runs.find((item) => item.run_id === "run-4") as RunFull;
    expect(count(nodeCount)).toBe(fixtures.autoResponse.pipeline.nodes.length);
    expect(face("VerifyAction")).toMatch(/^verified \d/);
    expect(face("VerifyAction")).not.toMatch(/median|p95/);
    expect(face("PollFn")).toBe("not reached");
    expect(count('.pl-node[data-run-state="reached"]')).toBe(run.state_path.length + 3);
    expect(count('.pl-node[data-run-state="not-reached"]')).toBe(fixtures.autoResponse.pipeline.nodes.length - run.state_path.length - 3);
    expect(document.querySelector('.react-flow__node [data-node="Done"]')?.getAttribute("data-state")).toBe("highlight");
    expect(document.querySelector('.react-flow__node [data-node="PollFn"]')?.getAttribute("data-state")).toBe("dim");
    expect(count('.pt-edge[data-state="highlight"]')).toBeGreaterThan(0);
    expect(document.querySelector("[data-run-route]")?.getAttribute("data-run-route")).toBe("auto");
    expect(document.querySelector('[data-run-time="t4"]')?.getAttribute("data-recorded")).toBe("true");
    expect(document.querySelector('[data-run-metric="mttr"]')?.textContent).not.toMatch(/no time/);
  });

  it("says 'not recorded' and 'no time' for what a run that is still waiting does not have, never zero", async () => {
    renderApp("/auto-response?scan=vuln&show=run-2");
    await waitFor(() => expect(count('[data-run-strip="run-2"]')).toBe(1));
    expect(select().value).toBe("run-2");
    const t3 = document.querySelector('[data-run-time="t3"]') as HTMLElement;
    expect(t3.getAttribute("data-recorded")).toBe("false");
    expect(t3.textContent).toContain("not recorded");
    expect(document.querySelector('[data-run-interval="acted"]')?.textContent).toContain("no time");
    expect(document.querySelector('[data-run-metric="mttr"]')?.textContent).toContain("no time");
    expect(document.querySelector("[data-run-route]")?.getAttribute("data-run-route")).toBe("human");
    expect(face("RequestApproval")).toBe("in acted: no time");
    expect(document.querySelector('[data-run-strip]')?.textContent).not.toMatch(/\b0 ms\b/);
  });

  it("goes back to the medians from the select, from the button and from Reset", async () => {
    renderApp("/auto-response?scan=vuln&show=run-4");
    await waitFor(() => expect(count("[data-run-strip]")).toBe(1));
    fireEvent.click(screen.getByRole("button", { name: "Back to all runs" }));
    await waitFor(() => expect(count("[data-run-strip]")).toBe(0));
    expect(face("VerifyAction")).toMatch(/median/);
    fireEvent.change(select(), { target: { value: "run-5" } });
    await waitFor(() => expect(count('[data-run-strip="run-5"]')).toBe(1));
    fireEvent.change(select(), { target: { value: "" } });
    await waitFor(() => expect(count("[data-run-strip]")).toBe(0));
    fireEvent.change(select(), { target: { value: "run-5" } });
    await waitFor(() => expect(count("[data-run-strip]")).toBe(1));
    fireEvent.click(document.querySelector('[data-action="reset"]') as HTMLElement);
    await waitFor(() => expect(count("[data-run-strip]")).toBe(0));
  });

  it("is driven from the runs table: a run's drawer has a button that switches the pipeline to it", async () => {
    renderApp("/auto-response?scan=vuln&tab=runs");
    await waitFor(() => expect(count('[data-table="auto-runs"] tbody tr')).toBeGreaterThan(0));
    fireEvent.click(document.querySelector('[data-table="auto-runs"] tbody tr[data-row]') as HTMLElement);
    const button = await waitFor(() => {
      const found = document.querySelector('[data-action="show-on-pipeline"]');
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    const opened = document.querySelector("[data-drawer-body='run']")?.getAttribute("data-run-id");
    fireEvent.click(button);
    await waitFor(() => expect(count(`[data-run-strip="${opened}"]`)).toBe(1));
    expect(count(nodeCount)).toBe(fixtures.autoResponse.pipeline.nodes.length);
  });

  it("keeps account text as text, in the run strip, the select and the route reason", async () => {
    const hostile = {
      ...fixtures.autoResponse,
      runs: runs.map((run) => (run.run_id === "run-4" ? { ...run, title: HOSTILE, detail: HOSTILE, rule_id: HOSTILE, severity: HOSTILE, why_manual: HOSTILE, route_basis: HOSTILE } : run)),
    };
    stubApi({ "/api/auto-response": hostile });
    renderApp("/auto-response?scan=vuln&show=run-4");
    await waitFor(() => expect(count('[data-run-strip="run-4"]')).toBe(1));
    expect(document.querySelector("[data-run-strip]")?.textContent).toContain(HOSTILE);
    expect(select().textContent).toContain(HOSTILE);
    expect(count("img")).toBe(0);
    expect(count("[onerror]")).toBe(0);
    expect((window as unknown as { __pwn?: number }).__pwn).toBeUndefined();
  });
});
