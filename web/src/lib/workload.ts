/**
 * Workload management (Splunk Enterprise): the workload pools and rules the workloads build
 * part reads (ingestion connectors/splunk/workloads.py), the stack's settings (whether it is
 * on, its default pools, the categories' weights) and what names each pool: saved searches,
 * roles and data model accelerations by their workload_pool setting, rules by their pool,
 * role, app and index terms.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

export interface CategoryWeights { cpuWeight?: number; memWeight?: number }
export interface WorkloadSettings {
  enabled?: boolean;
  defaultPool?: string;
  ingestPool?: string;
  categories?: Record<string, CategoryWeights>;
  pools?: number;
  rules?: number;
}

const props = (e: { properties?: unknown } | undefined): Record<string, unknown> => (e?.properties ?? {}) as Record<string, unknown>;
const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Types whose workload_pool setting names a pool. */
export const POOL_SETTING_TYPES = new Set(["savedSearch", "correlationSearch", "role", "dataModel"]);
export const CATEGORY_ORDER = ["search", "ingest", "misc"];

/** The stack's workload management settings (instance properties.workloadManagement). */
export function workloadSettings(instance: { properties?: unknown } | undefined): WorkloadSettings | undefined {
  const w = props(instance).workloadManagement;
  if (!w || typeof w !== "object") return undefined;
  const x = w as Record<string, unknown>;
  const categories: Record<string, CategoryWeights> = {};
  if (x.categories && typeof x.categories === "object") {
    for (const [k, v] of Object.entries(x.categories as Record<string, unknown>)) {
      const c = props({ properties: v });
      categories[k] = { cpuWeight: num(c.cpuWeight), memWeight: num(c.memWeight) };
    }
  }
  return {
    enabled: typeof x.enabled === "boolean" ? x.enabled : undefined,
    defaultPool: str(x.defaultPool),
    ingestPool: str(x.ingestPool),
    categories: Object.keys(categories).length ? categories : undefined,
    pools: num(x.pools),
    rules: num(x.rules),
  };
}

/** The pool an object's workload_pool setting names (a search, role or data model acceleration). */
export function namedPool(e: Entity): string | undefined {
  if (!POOL_SETTING_TYPES.has(e.type)) return undefined;
  const p = props(e);
  if (e.type === "dataModel") return str(props({ properties: p.acceleration }).workloadPool);
  return str(p.workloadPool);
}

export const poolCategory = (pool: Entity): string | undefined => str(props(pool).category);

/** Pools in category order (search, ingest, misc), then by name. */
export function sortPools(pools: Entity[]): Entity[] {
  const rank = (e: Entity) => { const i = CATEGORY_ORDER.indexOf(poolCategory(e) ?? ""); return i < 0 ? CATEGORY_ORDER.length : i; };
  return [...pools].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

/** Rules in the order Splunk tries them (rules with no order last, by name). */
export function sortRules(rules: Entity[]): Entity[] {
  const order = (e: Entity) => num(props(e).order) ?? Number.MAX_SAFE_INTEGER;
  return [...rules].sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
}

const onStacks = (catalog: Catalog, type: string, instances: ReadonlySet<string>) =>
  catalog.ofType(type).filter((e) => e.instance !== undefined && instances.has(e.instance));

/** A stack's (or several stacks') pools and rules, sorted. */
export function workloadOf(catalog: Catalog, instances: ReadonlySet<string>): { pools: Entity[]; rules: Entity[] } {
  return { pools: sortPools(onStacks(catalog, "workloadPool", instances)), rules: sortRules(onStacks(catalog, "workloadRule", instances)) };
}

/** A pool, its weights and flags in words: "search · CPU 70 · memory 70 · default". */
export function poolText(pool: Entity, settings?: WorkloadSettings): string {
  const p = props(pool);
  const flags = [
    (p.defaultPool === true || settings?.defaultPool === pool.name) && "default search pool",
    (p.ingestPool === true || settings?.ingestPool === pool.name) && "ingest pool",
    p.defaultCategoryPool === true && p.defaultPool !== true && "default in its category",
  ].filter(Boolean);
  return [str(p.category), num(p.cpuWeight) !== undefined && `CPU ${num(p.cpuWeight)}`, num(p.memWeight) !== undefined && `memory ${num(p.memWeight)}`, ...flags]
    .filter(Boolean).join(" · ");
}

/** What a rule does: "→ high_perf", "move → limited_perf", "abort", "alert". */
export function ruleAction(rule: Entity): string {
  const p = props(rule);
  const action = str(p.action), pool = str(p.pool);
  if (action === "abort" || action === "alert") return action;
  return `${action === "move" ? "move " : ""}→ ${pool ?? "?"}`;
}

/** When a rule applies, in words ("always", "every_week 08:00–18:00, days 1,2,3,4,5"). */
export function ruleSchedule(rule: Entity): string {
  const p = props(rule);
  const s = str(p.schedule);
  if (!s || s === "always_on") return "always";
  const time = str(p.startTime) || str(p.endTime) ? ` ${str(p.startTime) ?? "?"}–${str(p.endTime) ?? "?"}` : "";
  const dates = str(p.startDate) || str(p.endDate) ? ` ${str(p.startDate) ?? "?"} to ${str(p.endDate) ?? "?"}` : "";
  const days = str(p.everyWeekDays) ? `, days ${str(p.everyWeekDays)}` : str(p.everyMonthDays) ? `, days of the month ${str(p.everyMonthDays)}` : "";
  return `${s.replace(/_/g, " ")}${time}${dates}${days}`;
}

/** The rules that name an object: a pool (by its pool), a role, app or index (by their terms). */
export function rulesNaming(catalog: Catalog, e: Entity): Entity[] {
  if (e.instance === undefined) return [];
  const rules = catalog.ofType("workloadRule").filter((r) => r.instance === e.instance);
  const key = e.type === "workloadPool" ? "pool" : e.type === "role" ? "roles" : e.type === "app" ? "apps" : e.type === "index" ? "indexes" : undefined;
  if (!key) return [];
  return sortRules(rules.filter((r) => {
    const v = props(r)[key];
    return key === "pool" ? v === e.name : strs(v).includes(e.name);
  }));
}

/** For a saved search: the rules that name its app (they may place it), else none. */
export function rulesForSearch(catalog: Catalog, e: Entity): Entity[] {
  if (e.instance === undefined || !e.app) return [];
  return sortRules(catalog.ofType("workloadRule").filter((r) => r.instance === e.instance && strs(props(r).apps).includes(e.app!)));
}

/** The objects whose workload_pool names this pool, by type. */
export function poolUsers(catalog: Catalog, pool: Entity): Entity[] {
  const out: Entity[] = [];
  for (const t of POOL_SETTING_TYPES) {
    for (const e of catalog.ofType(t)) if (e.instance === pool.instance && namedPool(e) === pool.name) out.push(e);
  }
  return out;
}

/** The pool object a search, role or data model names, if the stack has it. */
export function poolEntity(catalog: Catalog, e: Entity): { name: string; pool?: Entity } | undefined {
  const name = namedPool(e);
  if (!name || e.instance === undefined) return undefined;
  return { name, pool: catalog.findOne(e.instance, "workloadPool", name) };
}

/** Whether pools were read on this stack (a pool not found there is then really missing). */
export const hasPools = (catalog: Catalog, instance: string | undefined): boolean =>
  instance !== undefined && catalog.ofType("workloadPool").some((p) => p.instance === instance);
