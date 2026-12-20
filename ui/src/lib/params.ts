import { useCallback } from "react";
import { useSearchParams } from "react-router";

type Updates = Record<string, string | null | undefined>;

/**
 * The page's filters live in the address (?severity=high&service=S3), so a link or a reload keeps them and
 * the Back button undoes them. `set` changes several at once; an empty value removes the key.
 */
export function useQuery() {
  const [params, setParams] = useSearchParams();
  const set = useCallback(
    (updates: Updates, replace = true) => {
      setParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          for (const [key, value] of Object.entries(updates)) {
            if (value === null || value === undefined || value === "") next.delete(key);
            else next.set(key, value);
          }
          return next;
        },
        { replace },
      );
    },
    [setParams],
  );
  const get = (key: string, fallback = ""): string => params.get(key) ?? fallback;
  const list = (key: string): string[] => (params.get(key) ?? "").split(",").filter(Boolean);
  return { params, get, list, set };
}

export function toggleInList(items: string[], value: string): string {
  return (items.includes(value) ? items.filter((item) => item !== value) : [...items, value]).join(",");
}
