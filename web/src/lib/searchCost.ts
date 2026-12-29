/**
 * Search compute showback: who pays for reading. Saved searches' measured runtime (from
 * _audit, usage.runtimeSecs over usage.runtimeWindow) as search time a day, by owner team,
 * app, data product and domain; the costliest scheduled searches; and each index's read
 * cost. Ad-hoc search time is known by app only (usage.adhocRuntimeSecs on app objects),
 * never by user: the people who ran ad-hoc searches are not kept.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { groupsOf, UNASSIGNED } from "./showback";
import { inOrder } from "./order";

export const SAVED_TYPES = ["savedSearch", "correlationSearch", "scheduledView"] as const;

export type CostBy = "owner" | "app" | "product" | "domain";

export const COST_BY: { id: CostBy; label: string }[] = [
  { id: "owner", label: "Owner team" },
  { id: "app", label: "App" },
  { id: "product", label: "Data product" },
  { id: "domain", label: "Domain" },
];

/** Checks whose finding on a costly search says how to make it cheaper. */
export const COST_CHECKS = ["costlySpl", "duplicateScheduled", "runtime", "windowOverlap"] as const;

/** Days in one of each Splunk relative time unit (s, m, h, d, w, mon, q, y and their
 * long forms). */
const UNIT_DAYS: Record<string, number> = {
  s: 1 / 86400, sec: 1 / 86400, secs: 1 / 86400, second: 1 / 86400, seconds: 1 / 86400,
  m: 1 / 1440, min: 1 / 1440, mins: 1 / 1440, minute: 1 / 1440, minutes: 1 / 1440,
  h: 1 / 24, hr: 1 / 24, hrs: 1 / 24, hour: 1 / 24, hours: 1 / 24,
  d: 1, day: 1, days: 1,
  w: 7, week: 7, weeks: 7,
  mon: 30, month: 30, months: 30,
  q: 91, qtr: 91, qtrs: 91, quarter: 91, quarters: 91,
  y: 365, yr: 365, yrs: 365, year: 365, years: 365,
};

/** Days a Splunk relative window covers ("-30d", "-24h", "-7d@d", "-1y"); 30 (the build's
 * default usage window) when it is not said or its unit is not one Splunk knows. */
export function windowDays(w: string | undefined): number {
  const m = w && /^-(\d+)\s*([a-z]*)/i.exec(w.trim());
  if (!m) return 30;
  const unit = m[2] ? UNIT_DAYS[m[2].toLowerCase()] : 1;
  if (unit === undefined) return 30;
  const days = Number(m[1]) * unit;
  return days > 0 ? days : 30;
}

interface Usage { runtimeSecs?: number | null; runtimeWindow?: string; runs?: number; adhocRuntimeSecs?: number }
const usageOf = (e: Entity) => (e.usage ?? {}) as Usage;

/** An object's search time a day, in seconds (undefined: not measured). */
export function secsPerDay(e: Entity): number | undefined {
  const u = usageOf(e);
  return typeof u.runtimeSecs === "number" ? u.runtimeSecs / windowDays(u.runtimeWindow) : undefined;
}

export interface SearchCost {
  e: Entity;
  /** Search time a day, in seconds. */
  perDay: number;
  /** Runs in the window, and that window in days. */
  runs: number;
  days: number;
  /** Seconds a run, on average. */
  perRun: number | undefined;
  scheduled: boolean;
  /** Indexes it reads (lineage reads relationships; with index=* only the ones it names). */
  indexes: Entity[];
  /** Findings that say how to make it cheaper. */
  findings: { check: string; status: string }[];
  workloadPool?: string;
}

const INDEX_TERM = /\bindex\s*(?:=|::)\s*"?([^\s"()|,]+)/gi;
const INDEX_IN = /\bindex\s+in\s*\(([^)]*)\)/gi;

/** The index names a search writes out (lowercase), and whether it also uses a wildcard
 * (index=*, index=web*), as the look-back check reads them (health.py _named_indexes). */
export function namedIndexes(spl: string | undefined): { named: Set<string>; wild: boolean } {
  const terms: string[] = [];
  for (const m of (spl ?? "").matchAll(INDEX_TERM)) terms.push(m[1]);
  for (const m of (spl ?? "").matchAll(INDEX_IN)) terms.push(...m[1].replace(/,/g, " ").split(/\s+/).map((t) => t.trim().replace(/^"+|"+$/g, "")));
  const isWild = (t: string) => t.includes("*") || t.includes("?");
  return { named: new Set(terms.filter((t) => t && !isWild(t)).map((t) => t.toLowerCase())), wild: terms.some(isWild) };
}

/** Indexes not starting with _ per instance (made once per catalog). */
const plainMemo = new WeakMap<Catalog, Map<string, number>>();
function plainIndexes(catalog: Catalog, instance: string): number {
  let m = plainMemo.get(catalog);
  if (!m) {
    m = new Map();
    for (const ix of catalog.ofType("index")) if (!ix.name.startsWith("_")) m.set(ix.instance, (m.get(ix.instance) ?? 0) + 1);
    plainMemo.set(catalog, m);
  }
  return m.get(instance) ?? 0;
}

/** The indexes a search reads by lineage. A saved search's index=* (or index=web*) makes
 * lineage read every matching index: then only the indexes it names count, as in the
 * look-back check, and reads of every ordinary index of its stack (a macro can hide
 * index=*) are taken as a wildcard too. Ad-hoc search lineage already skips wildcards. */
function readIndexes(catalog: Catalog, e: Entity): Entity[] {
  const out: Entity[] = [];
  catalog.eachEdgeOfType(e.id, true, "reads", (_x, o) => { if (o?.type === "index" && !out.includes(o)) out.push(o); });
  if (e.type === "adhocSearch" || !out.length) return out;
  const search = (e.properties as Record<string, unknown> | undefined)?.search;
  const { named, wild } = namedIndexes(typeof search === "string" ? search : "");
  const stack = plainIndexes(catalog, e.instance);
  const unnamedPlain = out.filter((ix) => !named.has(ix.name.toLowerCase()) && !ix.name.startsWith("_")).length;
  if (!wild && !(stack > 1 && unnamedPlain >= stack)) return out;
  return out.filter((ix) => named.has(ix.name.toLowerCase()));
}

const costMemo = new WeakMap<Catalog, SearchCost[]>();

/** Every saved search with measured search time, costliest first. */
export function searchCosts(catalog: Catalog): SearchCost[] {
  const had = costMemo.get(catalog);
  if (had) return had;
  const out: SearchCost[] = [];
  for (const t of SAVED_TYPES) {
    for (const e of catalog.ofType(t)) {
      const perDay = secsPerDay(e);
      if (perDay === undefined || !(perDay > 0)) continue;
      const u = usageOf(e), p = (e.properties ?? {}) as Record<string, unknown>;
      const runs = typeof u.runs === "number" ? u.runs : 0;
      const pool = typeof p.workloadPool === "string" && p.workloadPool ? p.workloadPool : undefined;
      out.push({
        e, perDay, runs, days: windowDays(u.runtimeWindow), perRun: runs > 0 ? (u.runtimeSecs as number) / runs : undefined,
        scheduled: !!p.isScheduled, indexes: readIndexes(catalog, e),
        findings: (e.health?.checks ?? []).filter((c) => c.status !== "ok" && (COST_CHECKS as readonly string[]).includes(c.check)).map((c) => ({ check: c.check, status: c.status })),
        ...(pool ? { workloadPool: pool } : {}),
      });
    }
  }
  out.sort((a, b) => b.perDay - a.perDay || inOrder(a.e.name, b.e.name));
  costMemo.set(catalog, out);
  return out;
}

export interface CostRow {
  name: string;
  /** Saved searches' search time a day, in seconds. */
  saved: number;
  /** Ad-hoc and dashboard search time a day, in seconds (by app only). */
  adhoc: number;
  /** Saved searches counted here, whole or in part. */
  searches: number;
  /** Part of it is split from the indexes a search reads (it has no annotation). */
  estimated: boolean;
  /** The group is the search's app, as it names no owner team. */
  fromApp?: boolean;
}

/** Search time a day per group, the costliest first, "Unassigned" last. A saved search is
 * charged to its own annotation (owner team, domain, data product); with none, the owner
 * team is its app's, and the domain or product is split evenly among the indexes it reads
 * (marked estimated). By app, ad-hoc search time is added. With appFallback false (beside
 * the showback, whose rows are owner teams and Unassigned), a search with no owner team
 * goes to Unassigned instead of its app. */
export function costBy(catalog: Catalog, by: CostBy, opts: { appFallback?: boolean } = {}): CostRow[] {
  const appFallback = opts.appFallback ?? true;
  const rows = new Map<string, CostRow & { ids: Set<string> }>();
  const row = (name: string) => {
    let r = rows.get(name);
    if (!r) rows.set(name, (r = { name, saved: 0, adhoc: 0, searches: 0, estimated: false, ids: new Set() }));
    return r;
  };
  for (const c of searchCosts(catalog)) {
    const e = c.e;
    const add = (name: string, share: number, estimated: boolean, fromApp = false) => {
      const r = row(name);
      r.saved += c.perDay * share;
      r.ids.add(e.id);
      r.estimated ||= estimated;
      if (fromApp) r.fromApp = true;
    };
    if (by === "app") { add(e.app ?? UNASSIGNED, 1, false); continue; }
    const own = groupsOf(catalog, e, by);
    if (own.length) { for (const g of own) add(g, 1 / own.length, false); continue; }
    if (by === "owner") { add(appFallback && e.app ? e.app : UNASSIGNED, 1, false, appFallback && !!e.app); continue; }
    if (!c.indexes.length) { add(UNASSIGNED, 1, false); continue; }
    for (const ix of c.indexes) {
      const gs = groupsOf(catalog, ix, by);
      const share = 1 / c.indexes.length;
      if (!gs.length) add(UNASSIGNED, share, true);
      else for (const g of gs) add(g, share / gs.length, true);
    }
  }
  if (by === "app") {
    for (const a of catalog.ofType("app")) {
      const u = usageOf(a);
      if (typeof u.adhocRuntimeSecs === "number" && u.adhocRuntimeSecs > 0) row(a.name).adhoc += u.adhocRuntimeSecs / windowDays(u.runtimeWindow);
    }
  }
  return [...rows.values()]
    .map(({ ids, ...r }) => ({ ...r, searches: ids.size }))
    .filter((r) => r.saved > 0 || r.adhoc > 0)
    .sort((a, b) => Number(a.name === UNASSIGNED) - Number(b.name === UNASSIGNED) || b.saved + b.adhoc - (a.saved + a.adhoc) || inOrder(a.name, b.name));
}

export interface ReadCost { perDay: number; searches: number }

const readMemo = new WeakMap<Catalog, Map<string, ReadCost>>();

/** Each index's read cost: the search time a day of the searches that read it (saved
 * searches and ad-hoc search objects), each search's time split evenly among the indexes
 * it reads. A search with index=* counts only toward the indexes it names. */
export function readCosts(catalog: Catalog): Map<string, ReadCost> {
  const had = readMemo.get(catalog);
  if (had) return had;
  const m = new Map<string, ReadCost>();
  const charge = (perDay: number, indexes: Entity[]) => {
    for (const ix of indexes) {
      const r = m.get(ix.id) ?? { perDay: 0, searches: 0 };
      r.perDay += perDay / indexes.length;
      r.searches++;
      m.set(ix.id, r);
    }
  };
  for (const c of searchCosts(catalog)) charge(c.perDay, c.indexes);
  for (const e of catalog.ofType("adhocSearch")) {
    const perDay = secsPerDay(e);
    if (perDay && perDay > 0) charge(perDay, readIndexes(catalog, e));
  }
  readMemo.set(catalog, m);
  return m;
}

export const indexReadCost = (catalog: Catalog, id: string): ReadCost | undefined => readCosts(catalog).get(id);

/** Search time in words: "42 s", "12 min", "3.4 h". */
export function durationText(secs: number): string {
  if (!(secs > 0)) return "0 s";
  if (secs < 60) return `${secs < 10 ? secs.toFixed(1).replace(/\.0$/, "") : Math.round(secs)} s`;
  if (secs < 3600) return `${Math.round(secs / 60)} min`;
  const h = secs / 3600;
  return `${h < 10 ? h.toFixed(1).replace(/\.0$/, "") : Math.round(h).toLocaleString()} h`;
}

/** The workload pools the searches run in, with how many each. */
export function workloadPools(costs: SearchCost[]): { pool: string; searches: number; perDay: number }[] {
  const m = new Map<string, { pool: string; searches: number; perDay: number }>();
  for (const c of costs) {
    if (!c.workloadPool) continue;
    const r = m.get(c.workloadPool) ?? { pool: c.workloadPool, searches: 0, perDay: 0 };
    r.searches++;
    r.perDay += c.perDay;
    m.set(c.workloadPool, r);
  }
  return [...m.values()].sort((a, b) => b.perDay - a.perDay || inOrder(a.pool, b.pool));
}
