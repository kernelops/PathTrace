import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { Shell } from "../app/Shell";
import { ThemeProvider } from "../theme/ThemeProvider";
import alerts from "../api/fixtures/alerts.json";
import findings from "../api/fixtures/findings.json";
import overview from "../api/fixtures/overview.json";
import paths from "../api/fixtures/paths.json";
import session from "../api/fixtures/session.json";

export const fixtures = { alerts, findings, overview, paths, session };

type Answers = Record<string, unknown>;

/** Answers fetch() from the committed API fixtures (the demo workspace, scan vuln). */
export function stubApi(overrides: Answers = {}): void {
  const answers: Answers = {
    "/api/session": session,
    "/api/scans/vuln/overview": overview,
    "/api/scans/vuln/findings": findings,
    "/api/scans/vuln/alerts": alerts,
    "/api/scans/vuln/paths": paths,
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
