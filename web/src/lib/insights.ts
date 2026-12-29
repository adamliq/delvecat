import type { Entity, EntityType } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { effectiveDescription, owners } from "./annotate";
import { applies, label, propertyDefs, propertyValues, valueStrings } from "./structured";

/** Types people are expected to document and own (not fields, hosts, users...). */
export const DOCUMENTED_TYPES = new Set<EntityType>([
  "index", "sourcetype", "savedSearch", "correlationSearch", "dashboard", "lookup", "kvCollection",
  "macro", "dataModel", "eventtype", "soarPlaybook", "dbInput", "dbOutput", "dbConnection", "uebaModel",
] as EntityType[]);

const vendorCache = new WeakMap<Catalog, Set<string>>();

/** Apps written by Splunk or belonging to a Splunk product (same rule as ingestion). */
export function vendorApps(catalog: Catalog): Set<string> {
  let apps = vendorCache.get(catalog);
  if (apps) return apps;
  apps = new Set(
    catalog.entities
      .filter((e) => e.type === "app")
      .filter((e) => {
        const p = (e.properties ?? {}) as { author?: unknown; builtin?: unknown };
        return String(p.author ?? "").toLowerCase().includes("splunk") || Boolean(p.builtin) || (e.product && e.product !== "splunk");
      })
      .map((e) => e.name),
  );
  vendorCache.set(catalog, apps);
  return apps;
}

export const isVendor = (catalog: Catalog, e: Entity) =>
  e.sharing === "system" || Boolean(e.usage?.builtin) || (e.app !== undefined && vendorApps(catalog).has(e.app));

/** Objects people are expected to document: documented types, leaving out Splunk and product apps unless asked. */
export const isDocumented = (catalog: Catalog, e: Entity, includeVendor: boolean) =>
  DOCUMENTED_TYPES.has(e.type) && (includeVendor || !isVendor(catalog, e));

export interface Distribution {
  id: string;
  label: string;
  counts: { v: string; n: number }[];
}

/**
 * Objects per allowed value of each single-value structured property with fixed values
 * (e.g. tier), over the same objects as the coverage numbers. One pass over the objects.
 */
export function propertyDistributions(catalog: Catalog, includeVendor: boolean): Distribution[] {
  const defs = propertyDefs(catalog.bundle).filter((d) => d.allowedValues?.length && d.cardinality !== "multiple");
  if (!defs.length) return [];
  const tallies = defs.map(() => new Map<string, number>());
  for (const e of catalog.entities) {
    if (!isDocumented(catalog, e, includeVendor)) continue;
    const props = propertyValues(e);
    defs.forEach((d, i) => {
      const v = props[d.id];
      if (v === undefined || v === null) return;
      for (const s of new Set(valueStrings(v))) tallies[i].set(s, (tallies[i].get(s) ?? 0) + 1);
    });
  }
  return defs.map((d, i) => ({
    id: d.id,
    label: label(d),
    counts: (d.allowedValues as unknown[])
      .map((a) => String(a && typeof a === "object" && "value" in a ? (a as { value: unknown }).value : a))
      .map((v) => ({ v, n: tallies[i].get(v) ?? 0 })),
  }));
}

/** Objects per owning team (top ten), with how many are healthy. */
export function ownerCounts(catalog: Catalog, includeVendor: boolean, healthy: (e: Entity) => boolean, limit = 10): [string, { n: number; healthy: number }][] {
  const byOwner = new Map<string, { n: number; healthy: number }>();
  for (const e of catalog.entities) {
    if (!isDocumented(catalog, e, includeVendor)) continue;
    const ok = healthy(e);
    for (const o of owners(e)) {
      const c = byOwner.get(o) ?? { n: 0, healthy: 0 };
      c.n++;
      if (ok) c.healthy++;
      byOwner.set(o, c);
    }
  }
  return [...byOwner.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, limit);
}

export type Metric = "described" | "owned" | "inDomain" | "complete";

export const METRICS: { key: Metric; label: string }[] = [
  { key: "described", label: "Described" },
  { key: "owned", label: "Owned" },
  { key: "inDomain", label: "In a domain" },
  { key: "complete", label: "Required properties" },
];

export interface Coverage {
  group: string;
  total: number;
  /** metric -> [objects meeting it, objects it applies to] */
  counts: Record<Metric, [number, number]>;
}

export type GroupBy = "app" | "domain" | "type" | "instance";

/** Each documented object with which metrics apply to it and which it meets (bits in METRICS
 * order: applies << 4 | meets), worked out once per catalog: changing the grouping only
 * regroups them. */
const marked = new WeakMap<Catalog, Map<boolean, { e: Entity; bits: number }[]>>();
function marksOf(catalog: Catalog, includeVendor: boolean): { e: Entity; bits: number }[] {
  let byVendor = marked.get(catalog);
  if (!byVendor) marked.set(catalog, (byVendor = new Map()));
  let list = byVendor.get(includeVendor);
  if (list) return list;
  const required = propertyDefs(catalog.bundle).filter((d) => d.required);
  list = [];
  for (const e of catalog.entities) {
    if (!isDocumented(catalog, e, includeVendor)) continue;
    const needsProps = required.some((d) => applies(d, e));
    const meets = [Boolean(effectiveDescription(e)), owners(e).length > 0, Boolean(e.annotations?.domain), !(e.annotations?.missingProperties?.length)];
    let bits = (needsProps ? 0b1000 : 0) | 0b0111;
    bits <<= 4;
    meets.forEach((ok, i) => { if (ok) bits |= 1 << i; });
    list.push({ e, bits });
  }
  byVendor.set(includeVendor, list);
  return list;
}

/** Documentation, ownership, domain and required-property coverage per group. */
export function coverageBy(catalog: Catalog, by: GroupBy, includeVendor: boolean): { overall: Coverage; groups: Coverage[] } {
  const empty = (group: string): Coverage => ({
    group, total: 0, counts: { described: [0, 0], owned: [0, 0], inDomain: [0, 0], complete: [0, 0] },
  });
  const groups = new Map<string, Coverage>();
  const overall = empty("All");
  const metrics = METRICS.map((m) => m.key);
  for (const { e, bits } of marksOf(catalog, includeVendor)) {
    const key = by === "app" ? (e.app ?? "(no app)") : by === "domain" ? (e.annotations?.domain ?? "(no domain)") : by === "instance" ? e.instance : e.type;
    let g = groups.get(key);
    if (!g) groups.set(key, (g = empty(key)));
    for (const c of [g, overall]) {
      c.total++;
      for (let i = 0; i < metrics.length; i++) {
        if (!(bits & (1 << (i + 4)))) continue;
        const count = c.counts[metrics[i]];
        count[1]++;
        if (bits & (1 << i)) count[0]++;
      }
    }
  }
  return { overall, groups: [...groups.values()].sort((a, b) => b.total - a.total || a.group.localeCompare(b.group)) };
}

/** One usage number per object: runs, views, searches and ad-hoc references added up. */
export function usageScore(e: Entity): number | undefined {
  const u = e.usage;
  if (!u) return undefined;
  let sum = 0;
  for (const x of [u.runs, u.views, u.searches, u.adhocSearches, u.panelSearchRuns]) if (typeof x === "number") sum += x;
  return sum;
}

export const USAGE_GROUPS: { label: string; types: EntityType[]; measure: string }[] = [
  { label: "Indexes", types: ["index"], measure: "searches referencing it" },
  { label: "Sourcetypes", types: ["sourcetype"], measure: "searches referencing it" },
  { label: "Searches and detections", types: ["savedSearch", "correlationSearch"], measure: "runs" },
  { label: "Ad-hoc searches", types: ["adhocSearch"], measure: "runs" },
  { label: "Dashboards", types: ["dashboard"], measure: "views" },
  { label: "Lookups and macros", types: ["lookup", "macro", "kvCollection"], measure: "searches referencing it" },
  { label: "Custom search commands", types: ["searchCommand"], measure: "searches running it" },
  { label: "Users", types: ["user"], measure: "searches run" },
] as { label: string; types: EntityType[]; measure: string }[];

/**
 * The most used objects of some types, highest first (objects with no use left out).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function mostUsed(catalog: Catalog, types: EntityType[], limit = 10): { entity: Entity; score: number }[] {
  return mostUsedEach(catalog, [types], limit)[0];
}

/** mostUsed for several lists of types in one pass over the catalog. */
export function mostUsedEach(catalog: Catalog, lists: EntityType[][], limit = 10): { entity: Entity; score: number }[][] {
  // The top few kept while scanning, in the order a full sort would give (highest score,
  // then name; ties in catalog order), without sorting every object.
  const tops = lists.map(() => [] as { entity: Entity; score: number }[]);
  const into = new Map<string, number[]>();
  lists.forEach((types, i) => { for (const t of types) into.set(t, [...(into.get(t) ?? []), i]); });
  const before = (a: { entity: Entity; score: number }, b: { entity: Entity; score: number }) =>
    b.score - a.score || nameOrder.compare(a.entity.name, b.entity.name);
  for (const entity of catalog.entities) {
    const at = into.get(entity.type);
    if (!at || !entity.usage) continue;
    const score = usageScore(entity) ?? 0;
    if (score <= 0) continue;
    const x = { entity, score };
    for (const i of at) {
      const top = tops[i];
      if (top.length === limit && before(x, top[limit - 1]) >= 0) continue;
      let k = top.length;
      while (k > 0 && before(x, top[k - 1]) < 0) k--;
      top.splice(k, 0, x);
      if (top.length > limit) top.pop();
    }
  }
  return tops;
}

/** The same order as localeCompare, without a collator per comparison. */
const nameOrder = new Intl.Collator();

const pctCache = new WeakMap<Catalog, Map<string, number>>();

/**
 * Share of same-type objects (with usage data) that this one is used more than,
 * 0-100; undefined when there is no usage data or fewer than five to compare.
 */
export function usagePercentile(catalog: Catalog, e: Entity): number | undefined {
  let cache = pctCache.get(catalog);
  if (!cache) {
    cache = new Map();
    const byType = new Map<string, { id: string; score: number }[]>();
    for (const x of catalog.entities) {
      const score = usageScore(x);
      if (score === undefined) continue;
      const list = byType.get(x.type) ?? [];
      list.push({ id: x.id, score });
      byType.set(x.type, list);
    }
    for (const list of byType.values()) {
      if (list.length < 5) continue;
      // Sorted once: everything before the first equal score is "below" (O(n log n)).
      list.sort((a, b) => a.score - b.score);
      let below = 0;
      for (let i = 0; i < list.length; i++) {
        if (i > 0 && list[i].score !== list[i - 1].score) below = i;
        cache.set(list[i].id, Math.round((100 * below) / list.length));
      }
    }
    pctCache.set(catalog, cache);
  }
  return cache.get(e.id);
}

export interface Kpi {
  key: string;
  label: string;
  value: number | undefined; // percent
  ok: number;
  of: number;
  target: number;
  sub: string;
}

/** Headline coverage numbers with targets, as in data catalog "insights" views. */
export function kpis(catalog: Catalog, includeVendor: boolean, extra: {
  fieldsInCim: [number, number]; fieldsWithTerm: [number, number];
}): Kpi[] {
  const { overall } = coverageBy(catalog, "type", includeVendor);
  const quality = catalog.entities.reduce((acc, e) => {
    if (e.quality) { acc[0] += e.quality.passed; acc[1] += e.quality.passed + e.quality.failed; }
    return acc;
  }, [0, 0] as [number, number]);
  const pct = ([ok, of]: [number, number]) => (of ? Math.round((100 * ok) / of) : undefined);
  const k = (key: string, label: string, pair: [number, number], target: number, sub: string): Kpi =>
    ({ key, label, value: pct(pair), ok: pair[0], of: pair[1], target, sub });
  return [
    k("owned", "Ownership", overall.counts.owned, 100, "objects with an owning team"),
    k("described", "Descriptions", overall.counts.described, 80, "objects with a description"),
    k("cim", "CIM coverage", extra.fieldsInCim, 85, "fields of mapped sourcetypes that are data model fields"),
    k("terms", "Glossary linkage", extra.fieldsWithTerm, 60, "sampled fields linked to a business term"),
    k("quality", "Checks passing", quality, 95, "data quality checks that passed"),
  ];
}
