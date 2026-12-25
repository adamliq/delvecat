import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { CIM_FIELDS } from "./cimReference";
import { fieldName } from "./fieldLineage";
import { lookupFieldEntities, schemaLookups } from "./lookups";
import { inOrder } from "./order";

/** Fields of a sourcetype (sampled or defined in props.conf), by name; for a lookup or KV
 * Store collection, its fields as field-like objects. */
export function schemaFields(catalog: Catalog, st: Entity): Entity[] {
  let perCatalog = fieldsCache.get(catalog);
  if (!perCatalog) fieldsCache.set(catalog, (perCatalog = new Map()));
  let fields = perCatalog.get(st);
  if (!fields) {
    const raw = st.type === "lookup" || st.type === "kvCollection"
      ? lookupFieldEntities(st)
      : (() => {
        const list: Entity[] = [];
        catalog.eachEdgeOfType(st.id, true, "contains", (_x, f) => { if (f?.type === "field") list.push(f); });
        return list;
      })();
    fields = byName(raw);
    perCatalog.set(st, fields);
  }
  return fields;
}

/** Fields worked out once per catalog: several Insights and Schemas panels ask for the
 * same sourcetypes (callers must not change the list). */
const fieldsCache = new WeakMap<Catalog, Map<Entity, Entity[]>>();
/** The same order as localeCompare, without creating a collator for every comparison. */
const collator = new Intl.Collator();

/** Sorted by field name (each name worked out once, not per comparison). */
function byName(fields: Entity[]): Entity[] {
  return fields
    .map((f) => [fieldName(f), f] as const)
    .sort((a, b) => collator.compare(a[0], b[0]))
    .map(([, f]) => f);
}

export type FieldType = "number" | "string" | "unknown";

/** Type of a field from sampling: number when every sampled value was numeric. */
export function fieldType(f: Entity): FieldType {
  const n = (f.properties as { numeric?: unknown } | undefined)?.numeric;
  return n === true ? "number" : n === false ? "string" : "unknown";
}

/** Share of sampled events without the field (1 - fill rate); undefined when not sampled. */
export function nullRate(f: Entity): number | undefined {
  const cov = ((f.properties as { observed?: { coverage?: unknown } } | undefined)?.observed ?? {}).coverage;
  return typeof cov === "number" ? 1 - cov : undefined;
}

const META = new Set(["_time", "host", "source", "sourcetype"]);

/** Field names of a data model: its own dataset fields, or the CIM reference when it has none. */
export function dataModelFields(dm: Entity): { names: Set<string>; fromReference: boolean } {
  const datasets = ((dm.properties ?? {}) as { datasets?: { name?: string; fields?: string[] }[] }).datasets ?? [];
  const own = new Set<string>();
  for (const d of datasets) {
    for (const raw of d.fields ?? []) {
      const n = raw.includes(".") ? raw.slice(raw.lastIndexOf(".") + 1) : raw;
      if (!META.has(n) && !datasets.some((x) => x.name === n)) own.add(n);
    }
  }
  if (own.size >= 3) return { names: own, fromReference: false };
  const ref = CIM_FIELDS[dm.name];
  return ref ? { names: new Set(ref), fromReference: true } : { names: own, fromReference: false };
}

/** Data models a sourcetype feeds: directly, or through a tag on it (CIM tagging). */
export function dataModelsOf(catalog: Catalog, st: Entity): Entity[] {
  let idx = modelIndex.get(catalog);
  if (!idx) modelIndex.set(catalog, (idx = buildModelIndex(catalog)));
  const out = new Map<string, Entity>();
  for (const dm of idx.direct.get(st.id) ?? []) out.set(dm.id, dm);
  for (const tag of idx.tags.get(st.id) ?? []) for (const dm of idx.tagUsers.get(tag) ?? []) out.set(dm.id, dm);
  return [...out.values()].sort((a, b) => inOrder(a.name, b.name));
}

/** Who maps to what, from the data models' and tags' relationships (a sourcetype's incoming
 * relationships include every host sending to it: millions on large estates). */
const modelIndex = new WeakMap<Catalog, { direct: Map<string, Entity[]>; tags: Map<string, string[]>; tagUsers: Map<string, Entity[]> }>();

function buildModelIndex(catalog: Catalog) {
  const direct = new Map<string, Entity[]>(); // sourcetype -> data models reading it
  const tags = new Map<string, string[]>(); // sourcetype -> tags mapped to it
  const tagUsers = new Map<string, Entity[]>(); // tag -> data models using it
  const add = <V,>(m: Map<string, V[]>, k: string, v: V) => {
    const l = m.get(k);
    if (l) l.push(v);
    else m.set(k, [v]);
  };
  // From the few data models and tags, not through every relationship (millions).
  for (const dm of catalog.ofType("dataModel")) {
    for (const x of catalog.edgesFrom(dm.id)) {
      if (x.type === "reads") add(direct, x.to, dm);
      else if (x.type === "uses") add(tagUsers, x.to, dm);
    }
  }
  for (const tag of catalog.ofType("tag")) for (const x of catalog.edgesFrom(tag.id)) if (x.type === "mapsTo") add(tags, x.to, tag.id);
  return { direct, tags, tagUsers };
}

export interface ModelFeeder {
  sourcetype: Entity;
  /** The data model's fields the sourcetype's sampled or defined fields lack (most
   * important first: CIM required fields lead when known); empty when it has them all. */
  missing: string[];
  /** False when the sourcetype has no fields in the catalog (nothing sampled). */
  sampled: boolean;
}

/** Sourcetypes feeding a data model (directly or through a CIM tag), with the model's fields
 * each lacks. */
export function modelFeeders(catalog: Catalog, dm: Entity): ModelFeeder[] {
  const want = [...dataModelFields(dm).names];
  // From the model's side of the cached index: the sourcetypes it reads, and those mapped to
  // a tag it uses (not every sourcetype asked for its models).
  let idx = modelIndex.get(catalog);
  if (!idx) modelIndex.set(catalog, (idx = buildModelIndex(catalog)));
  const usedTags = new Set<string>();
  for (const [tag, dms] of idx.tagUsers) if (dms.some((m) => m.id === dm.id)) usedTags.add(tag);
  const ids = new Set<string>();
  for (const [st, dms] of idx.direct) if (dms.some((m) => m.id === dm.id)) ids.add(st);
  for (const [st, tags] of idx.tags) if (tags.some((t) => usedTags.has(t))) ids.add(st);
  return [...ids].map((id) => catalog.byId.get(id))
    .filter((st): st is Entity => st?.type === "sourcetype" && st.instance === dm.instance)
    .map((st) => {
      const have = names(catalog, st);
      return { sourcetype: st, sampled: have.size > 0, missing: have.size ? want.filter((n) => !have.has(n)).sort(inOrder) : [] };
    })
    .sort((a, b) => a.missing.length - b.missing.length || inOrder(a.sourcetype.name, b.sourcetype.name));
}

export interface CimCoverage {
  models: Entity[];
  cimFields: Set<string>; // field names of the sourcetype that are data model fields
  pct: number | undefined; // undefined when the sourcetype maps to no data model
  fromReference: boolean;
}

export function cimCoverage(catalog: Catalog, st: Entity): CimCoverage {
  const models = dataModelsOf(catalog, st);
  const fields = schemaFields(catalog, st).map(fieldName);
  if (!models.length) return { models, cimFields: new Set(), pct: undefined, fromReference: false };
  const names = new Set<string>();
  let fromReference = false;
  for (const m of models) {
    const d = dataModelFields(m);
    d.names.forEach((n) => names.add(n));
    fromReference ||= d.fromReference;
  }
  const cimFields = new Set(fields.filter((n) => names.has(n)));
  return { models, cimFields, pct: fields.length ? Math.round((100 * cimFields.size) / fields.length) : undefined, fromReference };
}

/** Field names of a schema, as a set made once per object (similarity asks for every one). */
const nameSets = new WeakMap<Entity, Set<string>>();
const names = (catalog: Catalog, st: Entity) => {
  let set = nameSets.get(st);
  if (!set) nameSets.set(st, (set = new Set(schemaFields(catalog, st).map(fieldName))));
  return set;
};

/** Share of field names two schemas have in common (Jaccard). */
export function similarity(a: Set<string>, b: Set<string>): { shared: string[]; score: number } {
  const shared = [...a].filter((n) => b.has(n)).sort();
  const union = a.size + b.size - shared.length;
  return { shared, score: union ? shared.length / union : 0 };
}

/** Sourcetypes and lookups with the most similar field names, best first. */
export function similarSchemas(catalog: Catalog, st: Entity, limit = 6) {
  const mine = names(catalog, st);
  if (!mine.size) return [];
  return [...catalog.ofType("sourcetype"), ...schemaLookups(catalog)]
    // Not itself, nor the same sourcetype or lookup on another stack (always nearly equal).
    .filter((o) => o.id !== st.id && !(o.type === st.type && o.name === st.name))
    .map((o) => ({ entity: o, ...similarity(mine, names(catalog, o)) }))
    .filter((r) => r.shared.length)
    .sort(bestFirst)
    .reduce(onePerName(st.instance), [])
    // Sorted again: the own stack's copy can score lower than the copy whose place it took.
    .sort(bestFirst)
    .slice(0, limit);
}

type Similar = { entity: Entity; shared: string[]; score: number };
const bestFirst = (a: Similar, b: Similar) => b.score - a.score || b.shared.length - a.shared.length;
/** One entry per sourcetype or lookup name (the same one on several stacks would fill the list
 * with copies): the one on the object's own stack, else the best scoring (they come best first). */
const onePerName = (instance: string | undefined) => {
  const at = new Map<string, number>();
  return (out: Similar[], r: Similar) => {
    const key = `${r.entity.type}|${r.entity.name}`;
    const i = at.get(key);
    if (i === undefined) { at.set(key, out.length); out.push(r); }
    else if (r.entity.instance === instance && out[i].entity.instance !== instance) out[i] = r;
    return out;
  };
};

export type CompareStatus = "same" | "differs" | "onlyA" | "onlyB";

export interface CompareRow {
  name: string;
  a?: Entity;
  b?: Entity;
  status: CompareStatus;
}

/** Field-by-field comparison of two sourcetypes or lookups. */
export function compareSchemas(catalog: Catalog, a: Entity, b: Entity): CompareRow[] {
  const fa = new Map(schemaFields(catalog, a).map((f) => [fieldName(f), f]));
  const fb = new Map(schemaFields(catalog, b).map((f) => [fieldName(f), f]));
  return [...new Set([...fa.keys(), ...fb.keys()])].sort().map((name) => {
    const x = fa.get(name), y = fb.get(name);
    const status: CompareStatus = x && y
      ? (fieldType(x) === fieldType(y) || fieldType(x) === "unknown" || fieldType(y) === "unknown" ? "same" : "differs")
      : x ? "onlyA" : "onlyB";
    return { name, a: x, b: y, status };
  });
}

/** Sourcetypes that have at least one field. */
const withSchema = new WeakMap<Catalog, Entity[]>();
export const schemaSourcetypes = (catalog: Catalog): Entity[] => {
  let list = withSchema.get(catalog);
  if (!list) {
    list = catalog.ofType("sourcetype").filter((e) => schemaFields(catalog, e).length > 0).sort((a, b) => inOrder(a.name, b.name));
    withSchema.set(catalog, list);
  }
  return list;
};

/** Everything with a schema: sourcetypes with fields, then lookups and KV Store collections. */
export const schemaObjects = (catalog: Catalog) => [...schemaSourcetypes(catalog), ...schemaLookups(catalog)];
