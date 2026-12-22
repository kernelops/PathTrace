# PathTrace web UI

The dashboard front end: React 19, TypeScript 6, Vite 8, React Router 8, Recharts 3 for charts, @xyflow/react
with dagre for the attack-path and pipeline diagrams, Vitest and React Testing Library for tests. It has nine pages
and a light and a dark theme. It is served by the Starlette app in `src/pathtrace/web/` on **127.0.0.1** only.
Nothing is loaded from a CDN, a web font or any other site.

## Run it

You do not need Node to run the dashboard. The built files are committed in `src/pathtrace/web/static/`.

```
pip install -e ".[dashboard]"
make dashboard          # demo data, http://127.0.0.1:8501
make live-dashboard     # your own results (data/live), with Approve and Undo on live AWS
```

Both run `pathtrace dashboard`. `pathtrace dashboard --legacy` starts the old Streamlit dashboard instead. If
`static/index.html` is missing, `pathtrace dashboard` says so and exits with code 2; run `make ui-build`.

## Change it (needs Node 22 or newer)

| Command | What it does |
|---|---|
| `make ui-install` | `npm ci` in `ui/` |
| `make ui-dev` | Vite dev server with hot reload. It proxies `/api` to `127.0.0.1:8501`, so start the API first: `python -m pathtrace.web --workspace data/fixtures/demo` |
| `make ui-build` | `npm run build`: writes `src/pathtrace/web/static/` and `build-info.json` |
| `make ui-check` | lint, type check, Vitest and build (what CI runs) |

## Why the built files are committed

So that `pip install` plus `pathtrace dashboard` works on a machine with no Node, and so a reviewer sees what
runs. `static/build-info.json` holds a SHA-256 of every file under `ui/src`, `ui/public`, `index.html`,
`package-lock.json`, `vite.config.ts` and the tsconfig files. `tests/web/test_static_assets.py` recomputes it, so
changing the sources without running `make ui-build` fails the tests. CI also rebuilds and runs
`git diff --exit-code src/pathtrace/web/static`. The output folder is `static/`, not `dist/` or `build/`, because
both of those names are in `.gitignore`.

## Pages and routes

| Route | Page |
|---|---|
| `/` | Overview |
| `/findings` | Findings |
| `/paths`, `/paths/:pathId` | Attack paths |
| `/provenance` | Provenance |
| `/verification` | Verification |
| `/alerts` | Alerts |
| `/response` | Response (Approve, Deny, Undo) |
| `/auto-response` | Auto-response (the Lambda and Step Functions pipeline) |
| `/mitre`, `/mitre/:techniqueId` | MITRE ATT&CK |

The scan and path are in the query string (`?scan=`, `?path=`), so every view can be linked and reloaded.

## Folders

```
src/app/       shell (sidebar, top bar, scan and path selectors) and the route table (routes.tsx)
src/pages/     one file per page; pages/runs/ holds the Response run table and drawer
src/api/       typed fetch client, hooks, types, and fixtures/*.json (real API output, see below)
src/charts/    the SVG charts (bars, lines, scatter, heat map, waterfall, swim lane, timeline)
src/graph/     the attack-path diagram: model, dagre layout, canvas, toolbar, details panel, first view (`viewport.ts`: a graph opens at zoom 0.7 or more, so node names are at least 9 px on screen)
src/pipeline/  the Auto-response pipeline diagram; `runMode.ts` and `RunStrip.tsx` are "show this run" (a run's own times, route and faces on the diagram)
src/mitre/     the matrix, coverage chart, technique drawer, sources
src/theme/     light and dark colours as CSS variables, and the Light, Dark and System switch (`pathtrace.theme` in localStorage holds light, dark or system; `public/theme-init.js` applies it before the first paint)
```

`src/api/fixtures/*.json` is real API output for the demo workspace, written by
`python -m tests.web.api_fixtures --write`. A Python test fails when it is stale. The Vitest tests use it.

## Rules the code follows

- **Account text is data.** Names, ARNs, tags and event fields are rendered as React text only: no
  `dangerouslySetInnerHTML`, no markdown, in tables, graph labels, tooltips and the CSV export (cells that start with
  `=`, `+`, `-`, `@`, a tab or a carriage return get a leading apostrophe).
- **Read-only except two buttons.** The API has no write route except Approve and Undo (and Deny, which only
  records a refusal). They go through `pathtrace.dashboard.approvals`, which needs a fresh MFA code and a passing
  verifier. The server never imports boto3.
- **Colours come from CSS variables** (`src/theme/`), so a chart or graph that is drawn with them changes with the
  theme. Text must keep a contrast ratio of at least 4.5 and a size of at least 11 px.

## Add a page

1. Add `src/pages/MyPage.tsx` and a payload type in `src/api/types.ts`.
2. Add a builder in `src/pathtrace/web/payloads/`, a route in `src/pathtrace/web/routes.py`, and a case in
   `tests/web/api_fixtures.py`; run `python -m tests.web.api_fixtures --write`.
3. Add the page to `ROUTES` in `src/app/routes.tsx`.
4. Add a Vitest test next to it, and checks for it in `tests/web/browser_check.py` (real Chrome: counts read back
   from the DOM, contrast and colours in both themes, console errors, requests).
5. `make ui-check`, then commit the sources and the rebuilt `static/` together.

## Browser check

```
python -m tests.web.browser_check --workspace data/fixtures/demo --scan vuln
python -m tests.web.browser_check --workspace data/live --scan <newest scan name>
```

Starts the server on a free port, drives `/usr/bin/google-chrome` headless through every page and reads what was
drawn back from the DOM (node and edge counts against the API, overlaps, font sizes, contrast, computed colours in
both themes, console errors, requests that leave 127.0.0.1, and that a hostile account string stays literal text).
