import { useEffect, useMemo, useRef, useState } from "react";

/** Rows a long table on the Build page shows at first (the page stays short to move
 * around), and adds with Show more. */
export const FIRST_ROWS = 50;
export const ROW_STEP = 200;

export interface RowsShown<T> {
  shown: T[];
  /** Rows the find box keeps (all of them when it is empty). */
  matching: number;
  total: number;
  query: string;
  setQuery: (q: string) => void;
  more: () => void;
}

/** The rows whose text holds the query (any case); all of them for an empty query. */
export function matchRows<T>(rows: readonly T[], query: string, textOf: (row: T) => string): readonly T[] {
  const q = query.trim().toLowerCase();
  return q ? rows.filter((r) => textOf(r).toLowerCase().includes(q)) : rows;
}

/** A long table drawn FIRST_ROWS rows, then ROW_STEP at a time, with a box to find rows by their text:
 * thousands of imported rows otherwise make every change to the page slow. */
export function useRowsShown<T>(rows: readonly T[], textOf: (row: T) => string): RowsShown<T> {
  const [query, setQueryState] = useState("");
  const [limit, setLimit] = useState(FIRST_ROWS);
  const text = useRef(textOf);
  text.current = textOf;
  const matching = useMemo(() => matchRows(rows, query, text.current), [rows, query]);
  // A new list (an import, a removal) starts again from the first rows.
  useEffect(() => setLimit(FIRST_ROWS), [rows]);
  return {
    shown: matching.slice(0, limit),
    matching: matching.length,
    total: rows.length,
    query,
    setQuery: (q: string) => {
      setQueryState(q);
      setLimit(FIRST_ROWS);
    },
    more: () => setLimit((n) => n + ROW_STEP),
  };
}

/** The find box, once there are more rows than shown at first. */
export function RowsFind<T>({ r, label, placeholder }: { r: RowsShown<T>; label: string; placeholder: string }) {
  if (r.total <= FIRST_ROWS) return null;
  return (
    <input
      type="search"
      className="rows-find"
      aria-label={label}
      placeholder={placeholder}
      value={r.query}
      onChange={(e) => r.setQuery(e.target.value)}
    />
  );
}

/** "Showing 200 of 18,000 tenant names. Show 200 more", or that none match. */
export function RowsFoot<T>({ r, noun }: { r: RowsShown<T>; noun: string }) {
  if (r.query.trim() && r.matching === 0) return <p className="muted small" role="status">No {noun} match &ldquo;{r.query.trim()}&rdquo;.</p>;
  if (r.shown.length >= r.matching) {
    return r.query.trim() ? <p className="muted small" role="status">{r.matching.toLocaleString()} of {r.total.toLocaleString()} {noun} match.</p> : null;
  }
  const next = Math.min(ROW_STEP, r.matching - r.shown.length);
  return (
    <p className="muted small rows-foot" role="status">
      Showing {r.shown.length.toLocaleString()} of {r.matching.toLocaleString()} {noun}
      {r.query.trim() ? ` that match (${r.total.toLocaleString()} in all)` : ""}.{" "}
      <button type="button" className="link-btn" onClick={r.more}>Show {next.toLocaleString()} more</button>
    </p>
  );
}
