/** Scheduler load: when in the hour each stack's scheduled searches start, how often they
 * run, and what the scheduler reported for them (skipped and failed runs, run time). */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { cronMinutes, FREQUENCY_ORDER, frequencyLabel, runsPerDay } from "./cronMinutes";

export interface SchedRow {
  entity: Entity;
  stack: string;
  cron: string;
  /** Minutes of the hour it starts in; undefined when the schedule could not be read. */
  minutes?: number[];
  perDay?: number;
  frequency: string;
  /** A schedule window or allow_skew lets the scheduler move its start. */
  movable: boolean;
  /** From the scheduler's log over `window`, when the build read it. */
  runs?: number;
  skipped?: number;
  failed?: number;
  skipReasons?: Record<string, number>;
  avgRuntimeSecs?: number;
  maxRuntimeSecs?: number;
  window?: string;
  /** Average run time times runs a day: search time it takes a day, in seconds. */
  dailySecs?: number;
}

export interface BusyMinute {
  minute: number;
  count: number;
  searches: SchedRow[];
}

export interface StackLoad {
  stack: string;
  rows: SchedRow[];
  /** Searches starting in each minute of the hour, 0-59 (one search starting every hour at
   * :05 counts once at minute 5). */
  byMinute: number[];
  /** The most crowded minutes, most first (at most five, only minutes with a search). */
  busiest: BusyMinute[];
  /** Searches per frequency group, most frequent group first (only groups with a search). */
  byFrequency: { label: string; count: number }[];
  /** Whether any search has scheduler figures (runs, skipped, failed). */
  hasRuns: boolean;
  runs: number;
  skipped: number;
  failed: number;
  /** Searches whose schedule could not be read. */
  unreadable: number;
  /** The scheduler log window the figures cover (e.g. -24h), when they all share one. */
  window?: string;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
/** schedule_window / allow_skew: the build keeps them only when set to something other than 0. */
const isSet = (v: unknown) => (typeof v === "string" ? !["", "0", "0m", "0s", "0%"].includes(v.trim()) : typeof v === "number" ? v > 0 : v === true);

/** Enabled scheduled searches (reports, alerts, detections, scheduled views). */
export function isScheduledSearch(e: Entity): boolean {
  const p = props(e);
  return p.isScheduled === true && !e.disabled && typeof p.cronSchedule === "string" && p.cronSchedule.trim() !== "";
}

export function schedRow(e: Entity): SchedRow {
  const p = props(e);
  const cron = String(p.cronSchedule).trim();
  const minutes = cronMinutes(cron);
  const perDay = runsPerDay(cron);
  const s = (e.usage as { scheduler?: Record<string, unknown> } | undefined)?.scheduler;
  const avg = num(s?.avgRuntimeSecs);
  const movable = isSet(p.allowSkew) || isSet(p.scheduleWindow);
  const reasons = s?.skipReasons;
  return {
    entity: e,
    stack: e.instance,
    cron,
    ...(minutes ? { minutes } : {}),
    ...(perDay !== undefined ? { perDay } : {}),
    frequency: frequencyLabel(perDay),
    movable,
    ...(s ? {
      runs: num(s.total),
      skipped: num(s.skipped),
      failed: num(s.failed),
      avgRuntimeSecs: avg,
      maxRuntimeSecs: num(s.maxRuntimeSecs),
      window: typeof s.window === "string" ? s.window : undefined,
      ...(reasons && typeof reasons === "object" ? { skipReasons: reasons as Record<string, number> } : {}),
    } : {}),
    // Rounded to the millisecond: the product carries float noise (9.504000000000001) into the CSV.
    ...(avg !== undefined && perDay !== undefined ? { dailySecs: Math.round(avg * perDay * 1000) / 1000 } : {}),
  };
}

/** One entry per stack with an enabled scheduled search, in stack order. */
export function schedulerLoad(catalog: Catalog): StackLoad[] {
  const byStack = new Map<string, SchedRow[]>();
  for (const e of catalog.entities) {
    if (!isScheduledSearch(e)) continue;
    const list = byStack.get(e.instance);
    if (list) list.push(schedRow(e));
    else byStack.set(e.instance, [schedRow(e)]);
  }
  const order = catalog.bundle.instances.map((i) => i.id);
  const pos = (s: string) => { const i = order.indexOf(s); return i < 0 ? order.length : i; };
  return [...byStack.entries()]
    .sort(([a], [b]) => pos(a) - pos(b) || a.localeCompare(b))
    .map(([stack, rows]) => stackLoad(stack, rows));
}

export function stackLoad(stack: string, rows: SchedRow[]): StackLoad {
  const byMinute = Array(60).fill(0) as number[];
  const at: SchedRow[][] = Array.from({ length: 60 }, () => []);
  const freq = new Map<string, number>();
  let runs = 0, skipped = 0, failed = 0, unreadable = 0, hasRuns = false;
  const windows = new Set<string>();
  for (const r of rows) {
    for (const m of r.minutes ?? []) { byMinute[m]++; at[m].push(r); }
    if (!r.minutes) unreadable++;
    freq.set(r.frequency, (freq.get(r.frequency) ?? 0) + 1);
    if (r.runs !== undefined || r.skipped !== undefined || r.failed !== undefined) hasRuns = true;
    runs += r.runs ?? 0;
    skipped += r.skipped ?? 0;
    failed += r.failed ?? 0;
    if (r.window) windows.add(r.window);
  }
  const busiest = byMinute
    .map((count, minute) => ({ minute, count, searches: at[minute] }))
    .filter((b) => b.count > 0)
    .sort((a, b) => b.count - a.count || a.minute - b.minute)
    .slice(0, 5);
  const byFrequency = FREQUENCY_ORDER.filter((l) => freq.has(l)).map((label) => ({ label, count: freq.get(label)! }));
  return {
    stack, rows, byMinute, busiest, byFrequency, hasRuns, runs, skipped, failed, unreadable,
    ...(windows.size === 1 ? { window: [...windows][0] } : {}),
  };
}

/** "-24h" as "the last 24 hours"; other windows as given. */
export function windowText(w: string | undefined): string {
  const m = w ? /^-(\d+)([mhdw])$/.exec(w) : null;
  if (!m) return w ? `the window ${w}` : "the window the build read";
  const unit = { m: "minute", h: "hour", d: "day", w: "week" }[m[2] as "m" | "h" | "d" | "w"];
  return m[1] === "1" ? `the last ${unit}` : `the last ${m[1]} ${unit}s`;
}

/** Seconds as "0.4 s", "12 s", "3.5 min", "2.1 h". */
export function secondsText(s: number): string {
  if (s < 10) return `${s.toFixed(1)} s`;
  if (s < 120) return `${Math.round(s)} s`;
  if (s < 7200) return `${(s / 60).toFixed(1)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}
