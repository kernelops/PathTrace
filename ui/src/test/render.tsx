import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { Shell } from "../app/Shell";
import { ThemeProvider } from "../theme/ThemeProvider";
import accountGraph from "../api/fixtures/account-graph.json";
import alerts from "../api/fixtures/alerts.json";
import autoResponse from "../api/fixtures/auto-response.json";
import findings from "../api/fixtures/findings.json";
import graph from "../api/fixtures/graph.json";
import mitre from "../api/fixtures/mitre.json";
import mitreSources from "../api/fixtures/mitre-sources.json";
import mitreTechnique from "../api/fixtures/mitre-technique.json";
import overview from "../api/fixtures/overview.json";
import pathDetail from "../api/fixtures/path-detail.json";
import paths from "../api/fixtures/paths.json";
import provenance from "../api/fixtures/provenance.json";
import response from "../api/fixtures/response.json";
import responseRun from "../api/fixtures/response-run.json";
import responseVerify from "../api/fixtures/response-verify.json";
import session from "../api/fixtures/session.json";
import verification from "../api/fixtures/verification.json";

export const fixtures = {
  accountGraph,
  alerts,
  autoResponse,
  findings,
  graph,
  mitre,
  mitreSources,
  mitreTechnique,
  overview,
  pathDetail,
  paths,
  provenance,
  response,
  responseRun,
  responseVerify,
  session,
  verification,
};
/** The path the detail, provenance and verification fixtures are for. */
export const FIXTURE_PATH = pathDetail.path_id;

/** An answer that depends on the request: used for the POST routes. */
export type Reply = (body: Record<string, unknown>) => { status: number; body: unknown };
type Answers = Record<string, unknown>;
/** Every request the page made, as "METHOD url", so a test can say what was (not) sent. */
export const requests: string[] = [];

/** Answers fetch() from the committed API fixtures (the demo workspace, scan vuln). */
export function stubApi(overrides: Answers = {}): void {
  const answers: Answers = {
    "/api/session": session,
    "/api/scans/vuln/overview": overview,
    "/api/scans/vuln/findings": findings,
    "/api/scans/vuln/alerts": alerts,
    "/api/scans/vuln/paths": paths,
    "/api/scans/vuln/graph": graph,
    "/api/scans/vuln/account-graph": accountGraph,
    [`/api/scans/vuln/paths/${pathDetail.path_id}`]: pathDetail,
    [`/api/scans/vuln/paths/${pathDetail.path_id}/provenance`]: provenance,
    [`/api/scans/vuln/paths/${pathDetail.path_id}/verification`]: verification,
    "/api/response": response,
    "/api/response/runs/run-2": responseRun,
    "/api/response/runs/run-2/verify?scan=vuln": responseVerify,
    "/api/auto-response": autoResponse,
    "/api/mitre?scan=vuln": mitre,
    "/api/mitre/techniques/T1190?scan=vuln": mitreTechnique,
    "/api/mitre/sources": mitreSources,
    ...overrides,
  };
  requests.length = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      requests.push(`${method} ${url}`);
      const body = answers[method === "GET" ? url : `${method} ${url}`];
      if (body === undefined) {
        return new Response(JSON.stringify({ error: `no fixture for ${method} ${url}` }), { status: 404 });
      }
      if (typeof body === "function") {
        const sent = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        const reply = (body as Reply)(sent);
        return new Response(JSON.stringify(reply.body), { status: reply.status, headers: { "Content-Type": "application/json" } });
      }
      return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    }),
  );
}

/** The whole app at an address, with the API answered from fixtures. */
export function renderApp(address: string) {
  return render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[address]}>
        <Shell />
      </MemoryRouter>
    </ThemeProvider>,
  );
}
