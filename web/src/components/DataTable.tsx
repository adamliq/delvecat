import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { useHistoryParams } from "../lib/urlState";
import { downloadCsvRows } from "../lib/health";
import { usePrinting } from "../lib/printing";

export interface Column<T> {
  /** Header text. */
  label: string;
  /** A tooltip on the header: what the column counts when the label alone is not enough. */
  title?: string;
  /** The value sorted on, and written to CSV unless ``csv`` is given. */
  value: (row: T) => string | number | boolean | null | undefined;
  /**
   * What the CSV holds, when the sort value is a key a reader cannot use (a severity rank, a
   * part number standing for its name): the CSV should say what the cell shows.
   */
  csv?: (row: T) => string | number | boolean | null | undefined;
  /** The CSV header, when it must say more than the label (e.g. the unit of raw numbers). */
  csvLabel?: string;
  /** Left out of the CSV (e.g. a column of links, which would export as empty cells). */
  noCsv?: boolean;
  /** What the cell shows (defaults to the value). */
  render?: (row: T) => ReactNode;
  /** Not sortable (e.g. a chart). */
  noSort?: boolean;
  className?: string;
  /** Written to the CSV but not shown (e.g. a stack name that is the same in every row). */
  csvOnly?: boolean;
}

type Dir = "ascending" | "descending";
type Sort = { column: number; dir: Dir };

/** A sort as kept in the address: the column's label, with a leading "-" when descending.
 * By label, not position, so a link still sorts the same column when columns are added or
 * shown and hidden. Exported for tests. */
export function sortToParam(sort: Sort | null, labels: readonly string[]): string {
  if (!sort || labels[sort.column] === undefined) return "";
  return `${sort.dir === "descending" ? "-" : ""}${labels[sort.column]}`;
}
export function sortFromParam(value: string | null, labels: readonly string[]): Sort | null {
  if (!value) return null;
  const desc = value.startsWith("-");
  const column = labels.indexOf(desc ? value.slice(1) : value);
  return column < 0 ? null : { column, dir: desc ? "descending" : "ascending" };
}

/** What an empty cell shows: a dash a reader can see is empty, marked so styles.css can drop
 * the line from a card on a phone instead of printing a label with nothing after it. */
const EMPTY_CELL = <span className="cell-empty">—</span>;
const cellText = (v: unknown) => (v === null || v === undefined || v === "" ? EMPTY_CELL : String(v));

// One collator for every comparison: localeCompare with options builds a new one each call,
// which made sorting a column of 160,000 rows take over a second.
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** Compares two non-empty values (sortRows keeps empty ones last). */
function compare(a: unknown, b: unknown): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "boolean" && typeof b === "boolean") return Number(a) - Number(b);
  return collator.compare(String(a), String(b));
}

/** The CSV header and row maker for these columns. Exported for tests. */
export function csvColumns<T>(columns: Column<T>[]): { header: string[]; row: (r: T) => (string | number | undefined)[] } {
  const cols = columns.filter((c) => !c.noCsv);
  return {
    header: cols.map((c) => c.csvLabel ?? c.label),
    row: (r) => cols.map((c) => {
      const v = (c.csv ?? c.value)(r);
      return typeof v === "boolean" ? (v ? "yes" : "no") : (v ?? undefined);
    }),
  };
}

/** Sort rows by a column; empty values stay last. Each row's value is read once. Exported for tests. */
export function sortRows<T>(rows: T[], col: Column<T> | undefined, dir: Dir): T[] {
  if (!col) return rows;
  const sign = dir === "ascending" ? 1 : -1;
  const isEmpty = (v: unknown) => v === null || v === undefined || v === "";
  const values = rows.map((r) => col.value(r));
  // Text: each distinct value is put in order once (25,000 owners, not 500,000 rows, compared
  // by the collator), then rows are placed by that position (a counting sort: no comparisons).
  if (values.every((v) => isEmpty(v) || typeof v === "string")) {
    const rank = new Map<string, number>();
    for (const v of values) if (!isEmpty(v)) rank.set(v as string, 0);
    // Values the collator holds equal ("Web", "web") share a position, so rows keep their order.
    let n = 0, prev: string | undefined;
    for (const v of [...rank.keys()].sort(collator.compare)) {
      if (prev !== undefined && collator.compare(prev, v) !== 0) n++;
      rank.set(v, n);
      prev = v;
    }
    const last = rank.size ? n : -1;
    // Buckets: positions 0..last in the chosen direction, empty values after them.
    const bucket = Int32Array.from(values, (v) => (isEmpty(v) ? last + 1 : sign > 0 ? rank.get(v as string)! : last - rank.get(v as string)!));
    const at = new Int32Array(last + 3);
    for (const b of bucket) at[b + 1]++;
    for (let i = 1; i < at.length; i++) at[i] += at[i - 1];
    const out = new Array<T>(rows.length);
    for (let i = 0; i < rows.length; i++) out[at[bucket[i]]++] = rows[i];
    return out;
  }
  const keyed = rows.map((r, i) => ({ r, i, v: values[i] }));
  return keyed
    .sort((a, b) => {
      const emptyA = isEmpty(a.v);
      const emptyB = isEmpty(b.v);
      if (emptyA !== emptyB) return emptyA ? 1 : -1;
      return sign * compare(a.v, b.v) || a.i - b.i;
    })
    .map((x) => x.r);
}

const PRINT_MAX = 2000;

/** A table whose columns sort on click and whose rows download as CSV. */
let headingIds = 0;
/** The heading a table sits under: its section's or card's, else the nearest one above it. */
function nearestHeading(el: Element): HTMLElement | null {
  const own = el.closest("section, [role=tabpanel], .card")?.querySelector<HTMLElement>("h2, h3, h4");
  if (own) return own;
  for (let n: Element | null = el; n; n = n.parentElement) {
    for (let p = n.previousElementSibling; p; p = p.previousElementSibling) {
      const h = p.matches("h1, h2, h3, h4") ? p : [...p.querySelectorAll("h1, h2, h3, h4")].pop();
      if (h?.textContent?.trim()) return h as HTMLElement;
    }
  }
  return null;
}

function TableImpl<T>({
  rows,
  columns,
  rowKey,
  csvName,
  limit = 100,
  printMax = PRINT_MAX,
  initialSort,
  className = "mini-table",
  empty,
  label,
  rowClassName,
  scroll,
  count = true,
  sortState,
}: {
  rows: T[];
  columns: Column<T>[];
  rowKey: (row: T) => string;
  /** File name for "Download CSV"; no button without it. */
  csvName?: string;
  /** Rows shown (all of them go to the CSV). */
  limit?: number;
  /** Rows printed at most (the CSV has them all). */
  printMax?: number;
  initialSort?: { column: number; dir?: Dir };
  className?: string;
  empty?: ReactNode;
  /** Accessible name of the table (a visually hidden caption). */
  label?: string;
  /** A class for a row (e.g. the selected one). */
  rowClassName?: (row: T) => string | undefined;
  /** Always scroll inside the table with the header kept in view, however few rows. */
  scroll?: boolean;
  /** "12 rows" beside Download CSV; off where the text above already says how many. */
  count?: boolean;
  /** Keep the sort in the address under this key (replacing the entry, so Back leaves the
   * page rather than undoing sorts): the sort survives Back, a reload and a shared link. */
  sortParam?: string;
  /** The sort held by the caller (the address) instead of the table. */
  sortState?: [Sort | null, (next: Sort) => void];
}) {
  // Large tables show a page at a time: rendering thousands of rows can exhaust the browser.
  const [paged, setShown] = useState(limit);
  // A new list (another filter) starts again at one page.
  const firstRows = useRef(rows);
  useEffect(() => {
    if (firstRows.current !== rows) setShown(limit);
    firstRows.current = rows;
  }, [rows, limit]);
  // Printing shows every row (up to a cap), then the page goes back to its page size.
  const printing = usePrinting();
  const shown = printing ? Math.max(paged, Math.min(rows.length, printMax)) : paged;
  const [ownSort, setOwnSort] = useState<Sort | null>(
    initialSort ? { column: initialSort.column, dir: initialSort.dir ?? "ascending" } : null,
  );
  const sort = sortState ? sortState[0] : ownSort;
  // Callers often build `columns` inline, so the sort is keyed on the rows, the sort and the
  // sorted column's label, not on the columns array: otherwise every parent render re-sorted.
  const columnsRef = useRef(columns);
  // A table without a label is named by the heading it sits under, so screen readers can tell
  // the tables of a page (and their sort buttons) apart.
  const tableRef = useRef<HTMLTableElement>(null);
  // Ids for the column explanations: a title on the header reaches only mouse users, so the
  // same words are hidden text the sort button (or the header) is described by.
  const helpId = useId();
  useEffect(() => {
    const t = tableRef.current;
    if (!t || label) return;
    const h = nearestHeading(t);
    if (!h) return;
    if (!h.id) h.id = `table-heading-${++headingIds}`;
    t.setAttribute("aria-labelledby", h.id);
  });
  // A table wider than its box scrolls sideways: mark it, so on a phone its text cells keep a
  // readable width (styles.css) instead of squeezing into tall, mostly blank rows.
  useEffect(() => {
    const t = tableRef.current;
    const wrap = t?.parentElement;
    if (!t || !wrap || typeof ResizeObserver === "undefined") return;
    const check = () => { if (t.scrollWidth > wrap.clientWidth + 1) wrap.classList.add("table-scrolls"); };
    check();
    const ro = new ResizeObserver(check);
    ro.observe(wrap);
    return () => ro.disconnect();
  }, []);
  columnsRef.current = columns;
  const sortLabel = sort ? columns[sort.column]?.label : undefined;
  const sorted = useMemo(
    () => (sort ? sortRows(rows, columnsRef.current[sort.column], sort.dir) : rows),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rows, sort, sortLabel],
  );
  const toggle = (i: number) => {
    const next: Sort = sort?.column === i ? { column: i, dir: sort.dir === "ascending" ? "descending" : "ascending" } : { column: i, dir: "ascending" };
    if (sortState) sortState[1](next);
    else setOwnSort(next);
  };
  const [exporting, setExporting] = useState(false);
  const exportCsv = () => {
    setExporting(true);
    const csv = csvColumns(columns);
    downloadCsvRows(csvName!, csv.header, sorted, csv.row).finally(() => setExporting(false));
  };
  // A column whose values are all numbers is right-aligned, header and cells alike, unless the
  // caller set a class.
  const cls = columns.map((c) => c.className ?? (rows.length > 0 && rows.slice(0, 50).every((r) => { const v = c.value(r); return v == null || typeof v === "number"; }) && rows.slice(0, 50).some((r) => typeof c.value(r) === "number") && !c.render ? "num" : undefined));
  if (!rows.length && empty) return <>{empty}</>;
  return (
    <div className={`data-table${scroll || Math.min(shown, rows.length) > 25 ? " data-table-scroll" : ""}`}>
      {csvName && (
        <div className="data-table-bar">
          {count ? <span className="muted small">{rows.length.toLocaleString()} row{rows.length === 1 ? "" : "s"}</span> : <span />}
          <button type="button" className="btn btn-small" onClick={exportCsv} disabled={!rows.length || exporting} >{exporting ? "Preparing CSV…" : <>Download CSV{label && <span className="visually-hidden"> of {label}</span>}</>}</button>
        </div>
      )}
      <div className="table-wrap">
        <table className={className} ref={tableRef}>
          {label && <caption className="visually-hidden">{label}</caption>}
          {/* Cells are keyed by position: labels can repeat (SELECT a.name AS name, b.name AS name). */}
          <thead>
            <tr>
              {columns.map((c, i) => c.csvOnly ? null : (
                <th key={i} className={cls[i]} title={c.title} aria-sort={sort?.column === i ? sort.dir : undefined} aria-describedby={c.title && c.noSort ? `${helpId}-${i}` : undefined}>
                  {c.noSort ? c.label : (
                    <>
                      <button type="button" className="th-sort" onClick={() => toggle(i)} aria-describedby={c.title ? `${helpId}-${i}` : undefined}>
                        {c.label}
                        <span className="th-arrow" aria-hidden="true">{sort?.column === i ? (sort.dir === "ascending" ? "▲" : "▼") : "↕"}</span>
                      </button>
                      {/* Printed pages repeat the header row, but browsers leave buttons out of the copies. */}
                      <span className="th-print" aria-hidden="true">{c.label}</span>
                    </>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sorted.slice(0, shown).map((r) => (
              <tr key={rowKey(r)} className={rowClassName?.(r)}>
                {columns.map((c, i) => c.csvOnly ? null : <td key={i} className={cls[i]} data-label={c.label}>{c.render ? c.render(r) : cellText(c.value(r))}</td>)}
              </tr>
            ))}
            {/* An empty list says so rather than showing a bare header row. */}
            {!rows.length && <tr className="empty-row"><td colSpan={columns.filter((c) => !c.csvOnly).length}><span className="muted">Nothing to show.</span></td></tr>}
          </tbody>
        </table>
        {/* Out of the header cells, so the words do not join every column name; referenced by id. */}
        {columns.some((c) => c.title) && <div hidden>{columns.map((c, i) => (c.title && !c.csvOnly ? <span key={i} id={`${helpId}-${i}`}>{c.title}</span> : null))}</div>}
      </div>
      {rows.length > shown && (
        <p className="muted small table-more">
          Showing {shown.toLocaleString()} of {rows.length.toLocaleString()}{csvName ? "; the CSV has them all" : ""}.{" "}
          <button type="button" className="btn btn-small" onClick={() => setShown(shown + limit)}>
            Show {Math.min(limit, rows.length - shown).toLocaleString()} more
          </button>
        </p>
      )}
    </div>
  );
}

type DataTableProps<T> = Parameters<typeof TableImpl<T>>[0];

/** A table whose columns sort on click and whose rows download as CSV; with ``sortParam``,
 * its sort is kept in the address. */
export function DataTable<T>(props: DataTableProps<T>) {
  return props.sortParam && !props.sortState ? <UrlSortedTable {...props} sortParam={props.sortParam} /> : <TableImpl {...props} />;
}

/** The sort read from and written to the address. Only for tables given a sortParam: the
 * others need no router around them (tests render many without one). */
function UrlSortedTable<T>({ sortParam, ...props }: DataTableProps<T> & { sortParam: string }) {
  const [params, setParams] = useHistoryParams();
  const labels = props.columns.map((c) => c.label);
  const initial = props.initialSort ? { column: props.initialSort.column, dir: props.initialSort.dir ?? "ascending" } : null;
  const sort = params.has(sortParam) ? sortFromParam(params.get(sortParam), labels) : initial;
  const onSort = (next: Sort) => setParams((p) => {
    const n = new URLSearchParams(p);
    n.set(sortParam, sortToParam(next, labels));
    return n;
  }, { replace: true });
  return <TableImpl {...props} sortState={[sort, onSort]} />;
}
