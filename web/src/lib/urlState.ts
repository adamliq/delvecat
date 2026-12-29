import { useCallback, useRef } from "react";
import { useSearchParams, type NavigateOptions } from "react-router-dom";

export type ParamValue = string | number | boolean | undefined | null;

/** Keys whose values differ between two queries. */
function changedKeys(a: URLSearchParams, b: URLSearchParams): string[] {
  const keys = new Set([...a.keys(), ...b.keys()]);
  return [...keys].filter((k) => a.getAll(k).join("\u0000") !== b.getAll(k).join("\u0000")).sort();
}

/** Within this many milliseconds, further changes to the same keys (typing, dragging a
 * slider) replace the entry the first change made, so back skips the keystrokes. */
export const COALESCE_MS = 1500;
let lastChange: { keys: string; path: string; at: number; to: string } | undefined;

/**
 * How a change of the query goes into history: "none" when nothing changes; "replace" when
 * it changes the same keys as the change just before (typing); otherwise "push", so back
 * undoes a discrete change (a tab, a filter, a view).
 */
export function historyMode(prev: URLSearchParams, next: URLSearchParams, path = "", now = Date.now()): "none" | "replace" | "push" {
  const keys = changedKeys(prev, next).join(",");
  if (!keys) return "none";
  // Only while still on the entry that change made: after back, forward or any other move,
  // replacing would wipe out the entry the user went back to.
  const same = lastChange && lastChange.keys === keys && lastChange.path === path && now - lastChange.at < COALESCE_MS
    && prev.toString() === lastChange.to;
  lastChange = { keys, path, at: now, to: next.toString() };
  return same ? "replace" : "push";
}
/**
 * For tests.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function resetHistoryMode() { lastChange = undefined; }

/** The page the address is on (the router lives in the hash). */
const pagePath = () => (globalThis.location ? `${location.pathname}${(location.hash ?? "").split("?")[0]}` : "");

type Next = URLSearchParams | ((prev: URLSearchParams) => URLSearchParams);

/**
 * useSearchParams with back/forward that work: a discrete change is a new history entry,
 * a run of changes to the same keys (typing) is one. Pass `{ replace: true }` for changes
 * that are not the user's (defaults filled in, state written back from an effect).
 */
export function useHistoryParams(): [URLSearchParams, (next: Next, options?: NavigateOptions) => void] {
  const [params, setParams] = useSearchParams();
  const current = useRef(params);
  current.current = params;
  const set = useCallback((next: Next, options?: NavigateOptions) => {
    const prev = current.current;
    const value = typeof next === "function" ? next(new URLSearchParams(prev)) : next;
    // Nothing changed: no navigation (a new history key would reset the page's error
    // boundary and close open menus), also for replace.
    if (!changedKeys(prev, value).length && !options?.state) return;
    const mode = options?.replace ? "replace" : historyMode(prev, value, pagePath());
    current.current = value; // two changes in one event build on each other
    setParams(value, { ...options, replace: mode !== "push" });
  }, [setParams]);
  return [params, set];
}

/**
 * Page state kept in the URL, so a filtered view can be shared, bookmarked and restored
 * with back/forward (see useHistoryParams). Empty, false and null values are removed; true
 * is stored as "1". `reset` clears every other key first.
 */
export function useUrlState(): [URLSearchParams, (patch: Record<string, ParamValue>, reset?: boolean) => void] {
  const [params, setParams] = useHistoryParams();
  const update = useCallback(
    (patch: Record<string, ParamValue>, reset = false) =>
      setParams((p) => {
        const next = reset ? new URLSearchParams() : new URLSearchParams(p);
        for (const [k, v] of Object.entries(patch)) {
          if (v === undefined || v === null || v === false || v === "") next.delete(k);
          else next.set(k, v === true ? "1" : String(v));
        }
        return next;
      }),
    [setParams],
  );
  return [params, update];
}

export const flag = (params: URLSearchParams, key: string): boolean => params.get(key) === "1";
