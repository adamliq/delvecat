/**
 * How a detection is tuned, in one place: its ESCU filter macro (the
 * `<detection name in snake case>_filter` macro ESCU ships as `search *`), the ES suppressions
 * in force on it, its alert throttling and the ES risk factors that adjust its risk scores.
 * The build records the filter macro on the detection (properties.filterMacro); for an older
 * catalog it is worked out here the same way (delvecat_ingest/tuning.py).
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { detectionStatus, isDetection, type DetectionStatus } from "./coverage";

export type FilterState = "default" | "tuned" | "dropsAll" | "missing";

export const FILTER_LABELS: Record<FilterState, string> = {
  default: "Default (search *)",
  tuned: "Tuned",
  dropsAll: "Excludes everything",
  missing: "Missing",
};

/** The Search filter's values, by state ("none": the detection calls no filter macro). */
export const FILTER_FACET: Record<FilterState | "none", string> = {
  default: "default (never tuned)",
  tuned: "tuned",
  dropsAll: "excludes everything",
  missing: "missing",
  none: "no filter macro",
};

const KEEPS_ALL = new Set(["", "*", "search", "search *", "where true()", "search true()"]);
const DROPS_ALL = [
  /^(search\s+)?not\s*\(?\s*\*\s*\)?$/,
  /^where\s+(false\(\)|not\s+true\(\)|0|false)$/,
  /^(search|where)\s+(1\s*==?\s*0|0\s*==?\s*1|1\s*!=\s*1|0\s*!=\s*0)$/,
  /^(1\s*==?\s*0|0\s*==?\s*1)$/,
  /^head\s+(limit\s*=\s*)?0$/,
];

/** A filter macro's definition: as ESCU ships it (keeps everything), one that drops every
 * result (`search NOT *`, `where false()`, `search 1=0` and the like), or tuned. */
export function classifyFilter(definition: string | undefined | null): Exclude<FilterState, "missing"> {
  let text = (definition ?? "").replace(/\s+/g, " ").trim().toLowerCase();
  while (text.startsWith("|")) text = text.slice(1).trim();
  if (KEEPS_ALL.has(text)) return "default";
  if (DROPS_ALL.some((p) => p.test(text))) return "dropsAll";
  return "tuned";
}

const isAlnum = (ch: string) => (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9");

/** A detection's name as ESCU names its filter macro: without "ESCU - " and " - Rule", in
 * lower case, each run of other characters one underscore. */
export function snakeName(name: string): string {
  let n = name.trim();
  for (const p of ["ESCU - ", "ESCU-"]) if (n.startsWith(p)) n = n.slice(p.length);
  if (n.toLowerCase().endsWith(" - rule")) n = n.slice(0, -" - rule".length);
  let out = "", gap = false;
  for (const ch of n.toLowerCase()) {
    if (isAlnum(ch)) { if (gap && out) out += "_"; out += ch; gap = false; } else gap = true;
  }
  return out;
}

/** The detection's filter macro among the macros it calls: the one named after it, else the
 * only `*_filter` macro whose stem is part of its name. */
export function pickFilter(detectionName: string, called: string[]): string | undefined {
  const filters = [...new Set(called)].filter((m) => m.toLowerCase().endsWith("_filter"));
  if (!filters.length) return undefined;
  const own = snakeName(detectionName);
  const exact = filters.find((m) => m.toLowerCase() === `${own}_filter`);
  if (exact) return exact;
  const near = filters.filter((m) => { const stem = m.toLowerCase().slice(0, -"_filter".length); return !!stem && own.includes(stem); });
  return near.length === 1 ? near[0] : undefined;
}

export interface FilterMacro {
  name: string;
  state: FilterState;
  /** The macro, when the catalog has it. */
  entity?: Entity;
  definition?: string;
  /** Lookups the macro reads (exclusion lists, as its lineage links them). */
  lookups: Entity[];
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

function calledMacros(catalog: Catalog, e: Entity): Map<string, Entity> {
  const out = new Map<string, Entity>();
  catalog.eachEdgeOfType(e.id, true, "uses", (_x, m) => { if (m?.type === "macro" && !out.has(m.name)) out.set(m.name, m); });
  return out;
}

const filterCache = new WeakMap<Catalog, Map<string, FilterMacro | null>>();

/** The detection's filter macro (undefined: it calls none). */
export function filterMacroOf(catalog: Catalog, e: Entity): FilterMacro | undefined {
  let cache = filterCache.get(catalog);
  if (!cache) filterCache.set(catalog, (cache = new Map()));
  if (cache.has(e.id)) return cache.get(e.id) ?? undefined;
  const found = computeFilter(catalog, e);
  cache.set(e.id, found ?? null);
  return found;
}

function computeFilter(catalog: Catalog, e: Entity): FilterMacro | undefined {
  if (!isDetection(e)) return undefined;
  const called = calledMacros(catalog, e);
  const stored = props(e).filterMacro as { name?: string; state?: FilterState } | undefined;
  let name = typeof stored?.name === "string" ? stored.name : undefined;
  if (!name) {
    const missing = (e.lineage?.unresolved ?? []).filter((u) => u.startsWith("macro:")).map((u) => u.slice(6));
    name = pickFilter(e.name, [...called.keys(), ...missing]);
  }
  if (!name) return undefined;
  const entity = called.get(name);
  const definition = entity ? String(props(entity).definition ?? "") : undefined;
  const state: FilterState = stored?.state && Object.hasOwn(FILTER_LABELS, stored.state) ? stored.state : entity ? classifyFilter(definition) : "missing";
  const lookups: Entity[] = [];
  if (entity) {
    for (const x of catalog.edgesFrom(entity.id)) {
      const t = catalog.byId.get(x.to);
      if (t && (t.type === "lookup" || t.type === "kvCollection") && !lookups.includes(t)) lookups.push(t);
    }
  }
  return { name, state, ...(entity ? { entity, definition } : {}), lookups };
}

/** The Search filter's value for an object (none for what is not a detection). With the
 * catalog, as the Tuning block works it out (the build's properties.filterMacro, else from
 * lineage on an older catalog); without, from properties.filterMacro alone. */
export function filterFacet(e: Entity, catalog?: Catalog): string[] {
  if (!isDetection(e)) return [];
  const s = catalog ? filterMacroOf(catalog, e)?.state : (props(e).filterMacro as { state?: FilterState } | undefined)?.state;
  return [FILTER_FACET[s && Object.hasOwn(FILTER_LABELS, s) ? s : "none"]];
}

/** The CSV's "Tuned" value: Yes, No (as shipped), Excludes everything, Missing, or empty. */
export function tunedWord(f: FilterMacro | undefined): string {
  if (!f) return "";
  return f.state === "tuned" ? "Yes" : f.state === "default" ? "No (default filter)" : FILTER_LABELS[f.state];
}

export interface Tuning {
  filter?: FilterMacro;
  /** Suppressions in force that name it (all of its findings, or some). */
  mutedBy: DetectionStatus["mutedBy"];
  /** Alert throttling: quiet for this long after a firing, for results matching these fields. */
  throttle?: { period?: string; fields: string[] };
  /** ES risk factors on its stack that can adjust its risk scores. */
  riskFactors: Entity[];
}

/** Everything that tunes a detection. */
export function tuningOf(catalog: Catalog, e: Entity): Tuning {
  const p = props(e);
  const t = p.throttle as { period?: string | null; fields?: string[] } | null | undefined;
  const throttle = t && typeof t === "object" ? { ...(t.period ? { period: t.period } : {}), fields: Array.isArray(t.fields) ? t.fields : [] }
    : p.alertSuppress === true ? { fields: [] } : undefined;
  const riskObjects = (p.createsRisk ? (p.riskObjects ?? []) : []) as { type?: string | null }[];
  const types = new Set(riskObjects.map((o) => o.type).filter(Boolean));
  const riskFactors = p.createsRisk ? catalog.ofType("riskFactor").filter((f) => {
    if (f.instance !== e.instance || f.disabled) return false;
    const ty = (f.properties as { riskObjectType?: string } | undefined)?.riskObjectType;
    return !ty || types.has(ty);
  }) : [];
  const filter = filterMacroOf(catalog, e);
  return { ...(filter ? { filter } : {}), mutedBy: detectionStatus(catalog, e).mutedBy, ...(throttle ? { throttle } : {}), riskFactors };
}
