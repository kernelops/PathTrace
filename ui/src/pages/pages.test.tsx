import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { fixtures, renderApp, stubApi } from "../test/render";

const HOSTILE = "<img src=x onerror=window.__pwn=1>";

function table(id: string): HTMLElement {
  const found = document.querySelector<HTMLElement>(`[data-table="${id}"]`);
  if (!found) throw new Error(`no table ${id}`);
  return found;
}

function dataRows(id: string): HTMLElement[] {
  return [...table(id).querySelectorAll<HTMLElement>("tbody tr[data-row]")];
}

beforeEach(() => stubApi());

describe("shell", () => {
  it("lists the nine pages in order and keeps the scan in the links", async () => {
    renderApp("/?scan=vuln");
    await screen.findByRole("heading", { name: "Overview" });
    const names = within(screen.getByRole("navigation", { name: "Pages" }))
      .getAllByRole("link")
      .map((link) => link.textContent);
    expect(names).toEqual(["Overview", "Findings", "Attack paths", "Provenance", "Verification", "Alerts", "Response", "Auto-response", "MITRE ATT&CK"]);
    expect(screen.getByRole("link", { name: "Findings" }).getAttribute("href")).toBe("/findings?scan=vuln");
  });

  it("defaults to the newest scan and offers every scan", async () => {
    renderApp("/");
    const select = (await screen.findByTestId("scan-select")) as HTMLSelectElement;
    expect(select.value).toBe(fixtures.session.default_scan);
    expect(select.options).toHaveLength(fixtures.session.scans.length);
  });

  it("shows a placeholder for a page that is not built yet", async () => {
    renderApp("/response");
    expect(await screen.findByText("Response is not built yet")).toBeInTheDocument();
  });

  it("shows the path selector on Provenance and Verification only", async () => {
    const view = renderApp("/provenance?scan=vuln");
    expect(await screen.findByTestId("path-select")).toBeInTheDocument();
    view.unmount();
    renderApp("/findings?scan=vuln");
    await screen.findByRole("heading", { name: "Findings" });
    expect(screen.queryByTestId("path-select")).toBeNull();
  });

  it("shows the server's problems in a banner", async () => {
    stubApi({ "/api/session": { ...fixtures.session, problems: ["responses.json is not valid JSON"] } });
    renderApp("/?scan=vuln");
    expect(await screen.findByText("responses.json is not valid JSON")).toBeInTheDocument();
  });

  it("says so when the server cannot be reached", async () => {
    stubApi({ "/api/session": undefined });
    renderApp("/");
    expect(await screen.findByText(/Could not load this page/)).toBeInTheDocument();
  });
});

describe("Overview", () => {
  it("shows the fixture's counts", async () => {
    renderApp("/?scan=vuln");
    await screen.findByRole("heading", { name: "Overview" });
    const o = fixtures.overview;
    await waitFor(() => expect(document.querySelector('[data-metric="findings"]')).not.toBeNull());
    expect(document.querySelector('[data-metric="findings"] .metric-value')?.textContent).toBe(String(o.findings));
    expect(document.querySelector('[data-metric="paths"] .metric-value')?.textContent).toBe(String(o.paths));
    expect(document.querySelector('[data-metric="critical"] .metric-value')?.textContent).toBe(String(o.findings_by_severity.critical));
    expect(document.querySelector('[data-metric="mitre"] .metric-value')?.textContent).toBe(`${o.mitre.covered} of ${o.mitre.techniques}`);
    expect(dataRows("top-paths")).toHaveLength(o.top_paths.length);
    expect(document.querySelectorAll('[data-chart="bars"]').length).toBeGreaterThanOrEqual(5);
    expect(document.querySelector('[data-chart="lines"]')?.getAttribute("data-points")).toBe(String(o.trend.length));
  });

  it("shows the hygiene panel when the workspace has one", async () => {
    renderApp("/?scan=vuln");
    await screen.findByRole("heading", { name: "Overview" });
    await waitFor(() => expect(document.querySelector('[data-panel="hygiene"]')).not.toBeNull());
    expect(dataRows("hygiene-resources")).toHaveLength(fixtures.overview.hygiene.resources.length);
  });

  it("explains a workspace without hygiene data", async () => {
    stubApi({ "/api/scans/vuln/overview": { ...fixtures.overview, hygiene: { available: false } } });
    renderApp("/?scan=vuln");
    expect(await screen.findByText("No hygiene data in this workspace")).toBeInTheDocument();
  });
});

describe("Findings", () => {
  it("shows every finding with its MITRE chips", async () => {
    renderApp("/findings?scan=vuln");
    await screen.findByRole("heading", { name: "Findings" });
    await waitFor(() => expect(dataRows("findings").length).toBeGreaterThan(0));
    expect(dataRows("findings")).toHaveLength(16);
    expect(fixtures.findings.rows).toHaveLength(16);
    const chips = table("findings").querySelectorAll("[data-technique]");
    expect(chips).toHaveLength(fixtures.findings.rows.reduce((sum, row) => sum + row.techniques.length, 0));
    expect(chips.length).toBeGreaterThan(0);
  });

  it("filters by severity from the chips and from the address", async () => {
    renderApp("/findings?scan=vuln&severity=critical");
    await waitFor(() => expect(dataRows("findings").length).toBeGreaterThan(0));
    expect(dataRows("findings")).toHaveLength(fixtures.findings.by_severity.critical);
  });

  it("opens the evidence drawer from a row and closes it with Escape", async () => {
    renderApp("/findings?scan=vuln");
    await waitFor(() => expect(dataRows("findings").length).toBe(16));
    fireEvent.click(dataRows("findings")[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Evidence")).toBeInTheDocument();
    expect(within(dialog).getByText("How to fix it")).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("lists all 25 checks in the catalogue with pass, finding and skipped", async () => {
    renderApp("/findings?scan=vuln&tab=catalogue");
    await waitFor(() => expect(dataRows("catalogue").length).toBeGreaterThan(0));
    expect(dataRows("catalogue")).toHaveLength(25);
    const states = new Set(fixtures.findings.catalogue.map((c) => c.state));
    expect(states).toEqual(new Set(["pass", "finding", "skipped"]));
    expect(table("catalogue").textContent).toContain("is not in the snapshot");
  });

  it("shows hostile resource text as text", async () => {
    const rows = fixtures.findings.rows.map((row, index) => (index === 0 ? { ...row, resource: HOSTILE } : row));
    stubApi({ "/api/scans/vuln/findings": { ...fixtures.findings, rows } });
    renderApp("/findings?scan=vuln");
    await waitFor(() => expect(dataRows("findings")).toHaveLength(16));
    expect(document.querySelectorAll("img").length).toBe(0);
    expect(document.body.textContent).toContain(HOSTILE);
    expect((window as unknown as { __pwn?: number }).__pwn).toBeUndefined();
  });
});

describe("Alerts", () => {
  it("shows every alert, the sessions and the re-scored paths", async () => {
    renderApp("/alerts?scan=vuln");
    await screen.findByRole("heading", { name: "Alerts" });
    await waitFor(() => expect(dataRows("alerts").length).toBeGreaterThan(0));
    expect(dataRows("alerts")).toHaveLength(fixtures.alerts.alerts.length);
    expect(dataRows("rescored")).toHaveLength(fixtures.alerts.paths.length);
    expect(document.querySelector('[data-chart="swimlane"]')).not.toBeNull();
    const steps = fixtures.alerts.sessions.reduce((sum, s) => sum + s.steps.length, 0);
    expect(document.querySelectorAll(".swimlane-step")).toHaveLength(steps);
  });

  it("says what is missing when there is no events file", async () => {
    stubApi({
      "/api/scans/vuln/alerts": {
        ...fixtures.alerts,
        available: false,
        reason: "no events/vuln.json in the workspace",
        alerts: [],
        sessions: [],
        paths: [],
      },
    });
    renderApp("/alerts?scan=vuln");
    expect(await screen.findByText("No events file for this scan")).toBeInTheDocument();
    expect(screen.getByText(/no events\/vuln.json in the workspace/)).toBeInTheDocument();
  });
});
