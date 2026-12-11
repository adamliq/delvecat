import type { CatalogBundle, Entity } from "../generated/catalog";
import { csvCell } from "./csv";

export type HealthStatus = "ok" | "warning" | "critical";

export const healthStatus = (e: Entity): HealthStatus => (e.health?.status as HealthStatus) ?? "ok";
export const isUnused = (e: Entity) => Boolean(e.usage?.unused);
export const isBuiltin = (e: Entity) => Boolean(e.usage?.builtin);

export interface DailySeries {
  start: string;
  counts: number[];
}

export function dailySeries(e: Entity): DailySeries | null {
  const obs = ((e.properties ?? {}) as Record<string, unknown>).observed as Record<string, unknown> | undefined;
  const d = obs?.dailyEvents as DailySeries | undefined;
  return d && Array.isArray(d.counts) && d.counts.length ? d : null;
}

/** The reader's date of a time, "2026-11-27" (for file names: at 8 pm in Los Angeles it is
 * still the 27th, though already the 28th in UTC). */
export function localDate(d: Date = new Date()): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

export function dayLabel(start: string, offset: number): string {
  const d = new Date(`${start}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + offset);
  return d.toISOString().slice(0, 10);
}

/** A day-by-day list (``[{day: "2026-11-04", events: 3}, ...]``, as HEC's daily use is
 * kept) as a series with no gaps: days with no row count 0. Null when there are none. */
export function seriesOfDays(days: unknown, key: string): DailySeries | null {
  if (!Array.isArray(days)) return null;
  const by = new Map<string, number>();
  for (const d of days as Record<string, unknown>[]) {
    if (typeof d?.day === "string" && /^\d{4}-\d{2}-\d{2}$/.test(d.day)) by.set(d.day, Number(d[key] ?? 0) || 0);
  }
  if (!by.size) return null;
  const sorted = [...by.keys()].sort();
  const start = sorted[0], end = sorted[sorted.length - 1];
  const counts: number[] = [];
  for (let i = 0; dayLabel(start, i) <= end && i < 400; i++) counts.push(by.get(dayLabel(start, i)) ?? 0);
  return { start, counts };
}

/**
 * CSV with a header row; values are quoted so names with commas survive.
 * Text starting with = + - @ (or a tab / carriage return) gets a leading
 * apostrophe so spreadsheets show it instead of running it as a formula:
 * names and descriptions come from Splunk and annotations, not from us.
 */
export function toCsv(rows: (string | number | undefined)[][]): string {
  return rows.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}

export function downloadText(filename: string, text: string, type = "text/csv") {
  // A byte-order mark makes Excel read the CSV as UTF-8.
  // As separate parts: joining them would copy the whole text, tens of MB for a large catalog.
  saveParts(filename, type === "text/csv" ? ["\ufeff", text] : [text], type);
}

type Cell = string | number | undefined;

/** A CSV of many rows, written a few thousand rows at a time with a pause between, so the
 * page keeps responding while a file of tens of MB is made. */
export async function downloadCsvRows<T>(filename: string, header: Cell[], rows: readonly T[], toRow: (row: T) => Cell[]): Promise<void> {
  // Each chunk becomes a Blob as it is made: one Blob of all the text encodes it in one go
  // (half a second for 500,000 rows), and the text can be freed as soon as it is encoded.
  const parts: BlobPart[] = [new Blob(["\ufeff", toCsv([header])])];
  for (let i = 0; i < rows.length; i += CSV_CHUNK) {
    if (i) await new Promise((resolve) => setTimeout(resolve, 0));
    parts.push(new Blob([toCsv(rows.slice(i, i + CSV_CHUNK).map(toRow))]));
  }
  saveParts(filename, parts, "text/csv");
}

const CSV_CHUNK = 5000;

function saveParts(filename: string, parts: BlobPart[], type: string) {
  const url = URL.createObjectURL(new Blob(parts, { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * When the catalog's data was measured: the health report's "as of" time (a replayed
 * recording keeps its own time), else when the bundle was generated. Ages ("3 days
 * old", "2 hours ago") are counted from this, so an old catalog does not look stale.
 * Each stack of a merged catalog has its own health report: pass ``instance`` (the stack
 * of the object an age is of) to count from that stack's time.
 */
export function measuredAt(bundle: Pick<CatalogBundle, "generatedAt" | "ingestionReport">, instance?: string): number {
  const reports = bundle.ingestionReport?.filter((r) => r.connector === "health") ?? [];
  const report = (instance !== undefined ? reports.find((r) => r.instance === instance) : undefined)
    ?? reports.find((r) => !r.instance) ?? (instance === undefined ? reports[0] : undefined);
  const msg = report?.message;
  const t = msg ? Date.parse(msg.replace(/^as of /, "")) : NaN;
  return Number.isNaN(t) ? Date.parse(bundle.generatedAt) : t;
}
