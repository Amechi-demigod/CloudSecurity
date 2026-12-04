import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { useUrlState } from "./useUrlState";

/**
 * Query-string helpers for list views (search, filters, sort, page), so Back and a refresh keep the view.
 * The default of a key is never written. `readParams` / `patchParams` are pure so they work outside React;
 * `writeParams` uses history.replaceState (no history entry per keystroke), and `usePageParam` is the
 * router-aware equivalent for components (same replace semantics, and the router re-renders on change).
 */
export function readParams(search: string, keys: readonly string[], defaults: Record<string, string> = {}): Record<string, string> {
  const p = new URLSearchParams(search);
  return Object.fromEntries(keys.map((k) => [k, p.get(k) ?? defaults[k] ?? ""]));
}

/** The query string after applying `patch` (a value equal to its default, or empty, removes the key). */
export function patchParams(search: string, patch: Record<string, string | number | null>, defaults: Record<string, string> = {}): string {
  const p = new URLSearchParams(search);
  for (const [k, v] of Object.entries(patch)) {
    const s = v == null ? "" : String(v);
    if (s === "" || s === (defaults[k] ?? "")) p.delete(k);
    else p.set(k, s);
  }
  const out = p.toString();
  return out ? `?${out}` : "";
}

/** Write the patched query string with history.replaceState (outside React; the router does not re-render). */
export function writeParams(patch: Record<string, string | number | null>, defaults: Record<string, string> = {}): void {
  const next = patchParams(window.location.search, patch, defaults);
  window.history.replaceState(window.history.state, "", `${window.location.pathname}${next}${window.location.hash}`);
}

/** Split a multi-value filter ("a,b" or a single value) into its values; empty parts are dropped. */
export function splitMulti(s: string | null | undefined): string[] {
  return (s ?? "").split(",").map((x) => x.trim()).filter(Boolean);
}

/** The values of a multi-select filter in the query string (?type=a,b; repeated ?type=a&type=b also work). */
export function readMulti(params: URLSearchParams, key: string): string[] {
  return [...new Set(params.getAll(key).flatMap(splitMulti))];
}

/**
 * A multi-select filter kept in the URL as comma-separated values (?type=redis_cache,sql_server). A single
 * value (old links) reads as a list of one. An empty list removes the key; changes replace the history entry.
 */
export function useUrlMulti(key: string): [string[], (v: string[]) => void] {
  const [params, setParams] = useSearchParams();
  const raw = params.getAll(key).join("|");
  const value = useMemo(() => [...new Set(raw.split("|").flatMap(splitMulti))], [raw]);
  const set = useCallback(
    (v: string[]) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete(key);
          if (v.length) next.set(key, v.join(","));
          return next;
        },
        { replace: true },
      ),
    [key, setParams],
  );
  return [value, set];
}

/** A 1-based page number kept in the URL (?page=3). Page 1 is not written. */
export function usePageParam(key = "page"): [number, (n: number) => void] {
  const [raw, setRaw] = useUrlState(key, "1");
  const n = Math.max(1, Math.floor(Number(raw)) || 1);
  const set = useCallback((v: number) => setRaw(String(Math.max(1, v))), [setRaw]);
  return [n, set];
}
