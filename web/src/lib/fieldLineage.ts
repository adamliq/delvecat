import { finish, sortSteps } from "./sliced";
import type { Entity, FieldLineage } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { flow } from "./lineage";
import { inOrder } from "./order";

export type FieldHow = FieldLineage["used"][number]["how"][number];

export const HOW_LABELS: Record<FieldHow, string> = {
  filter: "filter",
  groupBy: "group by",
  aggregate: "aggregate",
  eval: "eval",
  rename: "rename",
  lookup: "lookup key",
  extract: "extract from",
  enrich: "enrich",
  join: "join key",
  dedup: "dedup",
  sort: "sort",
  select: "select",
  output: "output",
};

export const SOURCE_LABELS: Record<FieldLineage["source"], string> = {
  events: "fields of the events it searches",
  datamodel: "data model fields",
  lookup: "lookup fields",
  search: "columns of another search's results",
  database: "database columns",
  metrics: "metric dimensions",
  other: "fields of generated results",
};

/** The field name of a ``field`` entity ("acme:fw/src_ip" -> "src_ip"). */
export function fieldName(f: Entity): string {
  const p = (f.properties ?? {}) as { field?: unknown };
  return typeof p.field === "string" ? p.field : (f.displayName ?? f.name.split("/").pop() ?? f.name);
}

const linked = (catalog: Catalog, id: string, out: boolean, type: string) => {
  const list: Entity[] = [];
  catalog.eachEdgeOfType(id, out, type, (_x, e) => { if (e) list.push(e); });
  return list;
};
const edgeTargets = (catalog: Catalog, id: string, type: string) => linked(catalog, id, true, type);
const edgeSources = (catalog: Catalog, id: string, type: string) => linked(catalog, id, false, type);

export interface UsedField {
  name: string;
  how: FieldHow[];
  fields: Entity[]; // the sourcetype fields it was matched to
}

/** Fields a search uses, each with the sourcetype fields it resolved to. */
export function usedFields(catalog: Catalog, e: Entity): UsedField[] {
  const fl = e.lineage?.fields;
  if (!fl) return [];
  const resolved = edgeTargets(catalog, e.id, "readsField");
  return fl.used.map((u) => ({ name: u.name, how: u.how, fields: resolved.filter((f) => fieldName(f) === u.name) }));
}

const DEFINER_TYPES = new Set(["fieldExtraction", "fieldAlias", "calculatedField", "automaticLookup"]);

/** Alias pairs of a field alias: original field -> alias names. */
function aliasPairs(d: Entity): Map<string, string[]> {
  const aliases = ((d.properties ?? {}) as { aliases?: Record<string, unknown> }).aliases ?? {};
  const out = new Map<string, string[]>();
  for (const [k, v] of Object.entries(aliases)) {
    const original = k.replace(/^\d+\./, "");
    out.set(original, [...(out.get(original) ?? []), ...String(v).split(/\s+/).filter(Boolean)]);
  }
  return out;
}

/** Fields a configuration object derives from one of the fields it reads. */
export function derives(catalog: Catalog, definer: Entity, from: Entity): Entity[] {
  const defined = edgeTargets(catalog, definer.id, "definesField");
  if (definer.type !== "fieldAlias") return defined;
  const names = aliasPairs(definer).get(fieldName(from)) ?? [];
  return defined.filter((f) => names.includes(fieldName(f)));
}

export interface FieldReader {
  entity: Entity;
  how: FieldHow[]; // empty for configuration (aliases, calculated fields, lookups)
  defines: Entity[]; // fields a configuration object derives from this one
}

/** Objects that read a field: searches (with how) and configuration deriving other fields from it. */
export function fieldReaders(catalog: Catalog, field: Entity): FieldReader[] {
  const name = fieldName(field);
  return edgeSources(catalog, field.id, "readsField")
    .map((entity) => ({
      entity,
      how: entity.lineage?.fields?.used.find((u) => u.name === name)?.how ?? [],
      defines: derives(catalog, entity, field),
    }))
    .sort((a, b) => inOrder(a.entity.type, b.entity.type) || inOrder(a.entity.name, b.entity.name));
}

/** Configuration that defines a field (extractions, aliases, calculated fields, automatic lookups). */
export const fieldDefiners = (catalog: Catalog, field: Entity) => edgeSources(catalog, field.id, "definesField");

/** Fields a field is derived from, through the configuration that defines it. */
export function derivedFrom(catalog: Catalog, field: Entity): Entity[] {
  const out = new Map<string, Entity>();
  for (const d of fieldDefiners(catalog, field)) {
    for (const f of edgeTargets(catalog, d.id, "readsField")) {
      if (f.id !== field.id && derives(catalog, d, f).some((x) => x.id === field.id)) out.set(f.id, f);
    }
  }
  return [...out.values()];
}

export interface Affected {
  entity: Entity;
  depth: number;
  via?: Entity;
}

/**
 * What a change to a field could break: objects that read it, fields derived
 * from it (aliases, calculated fields, lookup outputs) and their readers, and
 * everything downstream of those in lineage.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function fieldImpact(catalog: Catalog, field: Entity, maxDepth = 10): Affected[] {
  // Once per field: the field page draws several times, and the walk can take 100 ms.
  let kept = impacts.get(catalog);
  if (!kept) impacts.set(catalog, (kept = new Map()));
  const key = `${maxDepth}|${field.id}`;
  return kept.get(key) ?? finish(fieldImpactSteps(catalog, field, maxDepth));
}

/** fieldImpact a step at a time (useSliced): from a common field the walk reaches much of
 * the catalog. */
export function* fieldImpactSteps(catalog: Catalog, field: Entity, maxDepth = 10): Generator<void, Affected[]> {
  let kept = impacts.get(catalog);
  if (!kept) impacts.set(catalog, (kept = new Map()));
  const key = `${maxDepth}|${field.id}`;
  const known = kept.get(key);
  if (known) return known;
  const out = yield* impactOf(catalog, field, maxDepth);
  kept.set(key, out);
  if (kept.size > 50) kept.delete(kept.keys().next().value!);
  return out;
}

const impacts = new WeakMap<Catalog, Map<string, Affected[]>>();

function* impactOf(catalog: Catalog, field: Entity, maxDepth: number): Generator<void, Affected[]> {
  const down = flow(catalog).down;
  // Configuration (aliases, calculated fields, lookups) only passes a change on to the
  // fields it derives from this one; searches pass it on to everything downstream.
  const next = (id: string, parent?: string): string[] => {
    const e = catalog.byId.get(id);
    if (!e) return [];
    if (e.type === "field") return edgeSources(catalog, id, "readsField").map((x) => x.id);
    if (DEFINER_TYPES.has(e.type)) {
      const from = parent ? catalog.byId.get(parent) : undefined;
      return from ? derives(catalog, e, from).map((f) => f.id) : [];
    }
    const out: string[] = [];
    down.each(id, (to) => out.push(to));
    return out;
  };
  const seen = new Map<string, Affected>();
  const parents = new Map<string, string>();
  let frontier = [field.id];
  const visited = new Set(frontier);
  let steps = 0;
  for (let depth = 1; depth <= maxDepth && frontier.length; depth++) {
    const nextFrontier: string[] = [];
    for (const id of frontier) {
      if (++steps % 2000 === 0) yield;
      for (const n of next(id, parents.get(id))) {
        if (visited.has(n)) continue;
        visited.add(n);
        const entity = catalog.byId.get(n);
        if (!entity) continue;
        parents.set(n, id);
        seen.set(n, { entity, depth, via: depth > 1 ? catalog.byId.get(id) : undefined });
        nextFrontier.push(n);
      }
    }
    frontier = nextFrontier;
  }
  return yield* sortSteps([...seen.values()], (a, b) => a.depth - b.depth || inOrder(a.entity.name, b.entity.name));
}
