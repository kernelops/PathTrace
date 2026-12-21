import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { Shell } from "../app/Shell";
import { ThemeProvider } from "../theme/ThemeProvider";
import accountGraph from "../api/fixtures/account-graph.json";
import alerts from "../api/fixtures/alerts.json";
import findings from "../api/fixtures/findings.json";
import graph from "../api/fixtures/graph.json";
import overview from "../api/fixtures/overview.json";
import pathDetail from "../api/fixtures/path-detail.json";
import paths from "../api/fixtures/paths.json";
import provenance from "../api/fixtures/provenance.json";
import session from "../api/fixtures/session.json";
import verification from "../api/fixtures/verification.json";

export const fixtures = { accountGraph, alerts, findings, graph, overview, pathDetail, paths, provenance, session, verification };
/** The path the detail, provenance and verification fixtures are for. */
export const FIXTURE_PATH = pathDetail.path_id;

type Answers = Record<string, unknown>;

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
    ...overrides,
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const body = answers[url];
      if (body === undefined) {
        return new Response(JSON.stringify({ error: `no fixture for ${url}` }), { status: 404 });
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
