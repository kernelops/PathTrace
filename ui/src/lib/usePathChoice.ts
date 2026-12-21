import { useEffect } from "react";
import { usePaths } from "../api/hooks";
import type { PathRow } from "../api/types";
import { useScan } from "../app/ScanContext";

export interface PathChoice {
  scan: string | null;
  /** The path ?path= names, else the top-ranked path of the scan, else null. */
  pathId: string | null;
  row: PathRow | null;
  rows: PathRow[];
  loading: boolean;
  error: Error | null;
}

/**
 * The path the Provenance and Verification pages show. With no ?path= the top-ranked path is used and put in
 * the address (replacing the entry, so Back does not loop), so the path selector in the top bar shows it too.
 */
export function usePathChoice(): PathChoice {
  const { scan, path, setPath } = useScan();
  const paths = usePaths(scan);
  const rows = paths.data?.rows ?? [];
  const first = rows[0]?.path_id ?? null;
  useEffect(() => {
    if (!path && first) setPath(first, true);
  }, [path, first, setPath]);
  const pathId = path ?? first;
  return {
    scan,
    pathId,
    row: rows.find((row) => row.path_id === pathId) ?? null,
    rows,
    loading: paths.loading,
    error: paths.error,
  };
}
