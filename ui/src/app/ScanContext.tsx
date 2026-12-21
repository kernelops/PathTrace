import { createContext, useCallback, useContext, useMemo, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import type { ScanInfo, Session } from "../api/types";

export interface ScanValue {
  session: Session;
  /** The scan every page shows: ?scan= when it names a scan, else the newest. */
  scan: string | null;
  scans: ScanInfo[];
  /** The path chosen for the Provenance and Verification pages (?path=), or null. */
  path: string | null;
  setScan: (name: string) => void;
  setPath: (id: string | null, replace?: boolean) => void;
  /** A link to another page that keeps the scan (and, for path pages, the path) in the address. */
  link: (to: string, params?: Record<string, string | undefined>) => string;
}

const ScanContext = createContext<ScanValue | null>(null);

const PATH_PAGES = ["/provenance", "/verification"];

export function ScanProvider({ session, children }: { session: Session; children: ReactNode }) {
  const [params, setParams] = useSearchParams();
  const asked = params.get("scan");
  const explicit = asked && session.scans.some((scan) => scan.name === asked) ? asked : null;
  const scan = explicit ?? session.default_scan;
  const path = params.get("path");

  const setScan = useCallback(
    (name: string) => {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          next.set("scan", name);
          next.delete("path");
          next.delete("open");
          return next;
        },
        { replace: false },
      );
    },
    [setParams],
  );
  const setPath = useCallback(
    (id: string | null, replace = false) => {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          if (id) next.set("path", id);
          else next.delete("path");
          return next;
        },
        { replace },
      );
    },
    [setParams],
  );

  const link = useCallback(
    (to: string, extra?: Record<string, string | undefined>) => {
      const [pathname = "/", query = ""] = to.split("?");
      const next = new URLSearchParams(query);
      for (const [key, value] of Object.entries(extra ?? {})) if (value !== undefined) next.set(key, value);
      if (explicit) next.set("scan", explicit);
      if (path && PATH_PAGES.some((page) => pathname.startsWith(page)) && !next.has("path")) next.set("path", path);
      const text = next.toString();
      return text ? `${pathname}?${text}` : pathname;
    },
    [explicit, path],
  );

  const value = useMemo(
    () => ({ session, scan, scans: session.scans, path, setScan, setPath, link }),
    [session, scan, path, setScan, setPath, link],
  );
  return <ScanContext.Provider value={value}>{children}</ScanContext.Provider>;
}

export function useScan(): ScanValue {
  const value = useContext(ScanContext);
  if (!value) throw new Error("useScan needs a ScanProvider");
  return value;
}
