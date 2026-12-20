import { useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { usePaths, useSession } from "../api/hooks";
import { Icon } from "../components/Icon";
import { EmptyState, ErrorBoundary, ErrorNote, Loading, PageHeader } from "../components/layout";
import { formatScore, formatShortTime } from "../lib/format";
import { ThemeToggle } from "../theme/ThemeToggle";
import { ROUTES } from "./routes";
import { ScanProvider, useScan } from "./ScanContext";

const PATH_PAGES = ["/provenance", "/verification"];

function ScanSelect() {
  const { scan, scans, setScan, session } = useScan();
  if (scans.length === 0) return <span className="topbar-note">No scans in this workspace</span>;
  return (
    <label className="topbar-field">
      <span>Scan</span>
      <select value={scan ?? ""} onChange={(event) => setScan(event.target.value)} aria-label="Scan" data-testid="scan-select">
        {scans.map((item) => (
          <option key={item.name} value={item.name}>
            {item.name}
            {item.name === session.default_scan ? " (newest)" : ""}
            {item.collected_at ? ` \u00b7 ${formatShortTime(item.collected_at)}` : ""}
          </option>
        ))}
      </select>
    </label>
  );
}

function PathSelect() {
  const { scan, path, setPath } = useScan();
  const paths = usePaths(scan);
  const rows = paths.data?.rows ?? [];
  return (
    <label className="topbar-field topbar-path">
      <span>Path</span>
      <select value={path ?? ""} onChange={(event) => setPath(event.target.value || null)} aria-label="Attack path" data-testid="path-select">
        <option value="">{paths.loading ? "Loading paths\u2026" : rows.length === 0 ? "No paths" : "Choose a path"}</option>
        {rows.map((row) => (
          <option key={row.path_id} value={row.path_id}>
            #{row.rank} {formatScore(row.score)} {row.route}
          </option>
        ))}
      </select>
    </label>
  );
}

function ProblemsBanner() {
  const { session } = useScan();
  if (session.problems.length === 0) return null;
  return (
    <div className="banner banner-warn" role="alert" data-banner="problems">
      <Icon name="warning" />
      <div>
        <strong>The workspace has problems.</strong>
        <ul>
          {session.problems.map((problem) => (
            <li key={problem} className="text">
              {problem}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function Frame() {
  const { session } = useScan();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const showPath = PATH_PAGES.some((page) => location.pathname.startsWith(page));
  const { link } = useScan();
  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className={`sidebar${menuOpen ? " sidebar-open" : ""}`}>
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            PT
          </span>
          <div>
            <strong>PathTrace</strong>
            <span className="brand-sub text" title={session.workspace}>
              {session.workspace}
            </span>
          </div>
        </div>
        <nav aria-label="Pages">
          <ul className="nav">
            {ROUTES.map((route) => (
              <li key={route.path}>
                <NavLink
                  to={link(route.path)}
                  end={route.path === "/"}
                  className={({ isActive }) => `nav-link${isActive ? " nav-active" : ""}`}
                  onClick={() => setMenuOpen(false)}
                  data-nav={route.label}
                >
                  <Icon name={route.icon} />
                  <span>{route.label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="sidebar-foot">
          <span>ATT&amp;CK v{session.attack.version}</span>
          <span>Server {session.server.version}</span>
        </div>
      </aside>
      <div className="main-col">
        <header className="topbar">
          <button
            type="button"
            className="btn btn-ghost menu-button"
            aria-label="Open the page list"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen(!menuOpen)}
          >
            <Icon name="menu" />
          </button>
          <ScanSelect />
          {showPath && <PathSelect />}
          <span className="toolbar-gap" />
          <span className="topbar-note" title="Account data stays on this machine">
            127.0.0.1 only
          </span>
          <ThemeToggle />
        </header>
        <ProblemsBanner />
        <main id="main" className="main" tabIndex={-1}>
          <ErrorBoundary resetKey={location.pathname + location.search}>
            <Routes>
              {ROUTES.flatMap((route) =>
                [route.path, ...(route.extra ?? [])].map((path) => <Route key={path} path={path} element={route.element} />),
              )}
              <Route
                path="*"
                element={
                  <>
                    <PageHeader title="Page not found" />
                    <EmptyState title="There is no such page">Pick one from the list on the left.</EmptyState>
                  </>
                }
              />
            </Routes>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}

/** Loads /api/session first; every page needs the scan list, the problems and the token it carries. */
export function Shell() {
  const session = useSession();
  if (session.error && !session.data) {
    return (
      <div className="boot">
        <ErrorNote error={session.error} onRetry={session.reload} />
        <p className="page-sub">
          The page talks to the PathTrace server on this machine. Start it with{" "}
          <code>python -m pathtrace.web</code> and reload.
        </p>
      </div>
    );
  }
  if (!session.data) {
    return (
      <div className="boot">
        <Loading what="the workspace" />
      </div>
    );
  }
  return (
    <ScanProvider session={session.data}>
      <Frame />
    </ScanProvider>
  );
}
