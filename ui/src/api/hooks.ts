import { useCallback, useEffect, useState } from "react";
import { apiUrl, getJson, scanUrl } from "./client";
import type {
  AccountGraph,
  Alerts,
  AutoResponse,
  Findings,
  Hygiene,
  MergedGraph,
  MitreAnswer,
  MitreDetail,
  MitreSources,
  Overview,
  PathDetail,
  PathsAnswer,
  Provenance,
  ResponseAnswer,
  RunFull,
  Session,
  Verification,
} from "./types";

export interface Loaded<T> {
  data: T | null;
  error: Error | null;
  loading: boolean;
  reload: () => void;
}

// Answers already fetched, by URL. A page shows the last answer at once and refreshes it in the background,
// so moving between pages does not blank the screen.
const cache = new Map<string, unknown>();

export function clearApiCache(): void {
  cache.clear();
}

interface State<T> {
  url: string | null;
  data: T | null;
  error: Error | null;
}

function initial<T>(url: string | null): State<T> {
  return { url, data: url ? ((cache.get(url) as T | undefined) ?? null) : null, error: null };
}

export function useApi<T>(url: string | null): Loaded<T> {
  const [state, setState] = useState<State<T>>(() => initial<T>(url));
  const [tick, setTick] = useState(0);

  // Another URL: take its cached answer (or nothing) in the same render, not after an effect.
  if (state.url !== url) setState(initial<T>(url));

  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    getJson<T>(url, controller.signal)
      .then((data) => {
        cache.set(url, data);
        if (!controller.signal.aborted) setState({ url, data, error: null });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setState((previous) => ({
          url,
          data: previous.url === url ? previous.data : null,
          error: error instanceof Error ? error : new Error(String(error)),
        }));
      });
    return () => controller.abort();
  }, [url, tick]);

  const reload = useCallback(() => setTick((value) => value + 1), []);
  const current = state.url === url;
  const data = current ? state.data : null;
  const error = current ? state.error : null;
  return { data, error, loading: url !== null && data === null && error === null, reload };
}

export const useSession = () => useApi<Session>("/api/session");
export const useOverview = (scan: string | null) => useApi<Overview>(scan ? scanUrl(scan, "overview") : null);
export const useFindings = (scan: string | null) => useApi<Findings>(scan ? scanUrl(scan, "findings") : null);
export const useAlerts = (scan: string | null) => useApi<Alerts>(scan ? scanUrl(scan, "alerts") : null);
export const useHygiene = () => useApi<Hygiene>("/api/hygiene");
export const usePaths = (scan: string | null) => useApi<PathsAnswer>(scan ? scanUrl(scan, "paths") : null);
export const useMergedGraph = (scan: string | null) => useApi<MergedGraph>(scan ? scanUrl(scan, "graph") : null);
export const useAccountGraph = (scan: string | null) =>
  useApi<AccountGraph>(scan ? scanUrl(scan, "account-graph") : null);
const pathUrl = (scan: string | null, id: string | null, page = ""): string | null =>
  scan && id ? scanUrl(scan, `paths/${encodeURIComponent(id)}${page}`) : null;
export const usePathDetail = (scan: string | null, id: string | null) =>
  useApi<PathDetail>(pathUrl(scan, id));
export const useProvenance = (scan: string | null, id: string | null) =>
  useApi<Provenance>(pathUrl(scan, id, "/provenance"));
export const useVerification = (scan: string | null, id: string | null) =>
  useApi<Verification>(pathUrl(scan, id, "/verification"));
export const useResponse = () => useApi<ResponseAnswer>("/api/response");
export const useRunDetail = (runId: string | null) =>
  useApi<RunFull>(runId ? `/api/response/runs/${encodeURIComponent(runId)}` : null);
export const useAutoResponse = () => useApi<AutoResponse>("/api/auto-response");
export const useMitre = (scan: string | null) => useApi<MitreAnswer>(apiUrl("/api/mitre", scan ? { scan } : {}));
export const useMitreTechnique = (id: string | null, scan: string | null) =>
  useApi<MitreDetail>(id ? apiUrl(`/api/mitre/techniques/${encodeURIComponent(id)}`, scan ? { scan } : {}) : null);
export const useMitreSources = () => useApi<MitreSources>("/api/mitre/sources");
