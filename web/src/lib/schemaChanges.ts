/**
 * Field-level schema drift between builds (Changes, Schemas tab). From the changes the
 * builds kept: field objects added and removed (one per sourcetype and field), a field's
 * type changed (number or text), and the field lists of lookups, KV store collections and
 * data model datasets. Field relationships are not compared between builds (they would
 * drown the rest): what still reads a removed field is worked out from this build alone.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { listChange, type DiffRow, type RangeChanges } from "./changes";
import { isSensitive } from "./governance";
import { inOrder } from "./order";

/** Rows each list keeps at most (as a build lists up to 500 relationships of each kind). */
export const SCHEMA_LIST_CAP = 500;

/** Objects whose field list (properties.fields) is compared. */
const LIST_TYPES: ReadonlySet<string> = new Set(["lookup", "kvCollection", "dataModelDataset"]);

/** What holds the fields: a sourcetype, a lookup, a KV store collection or a data model dataset. */
export interface FieldHolder {
  key: string;
  type: string;
  name: string;
  stack: string;
  /** The object, when the catalog has it. */
  entity?: Entity;
}

export interface FieldChange {
  holder: FieldHolder;
  field: string;
  /** The field object (sourcetype fields), when there is one. */
  id?: string;
  kind: "added" | "removed" | "type";
  before?: string;
  after?: string;
  /** Removed: from configuration, from a sample of events, or not known (an older build). */
  origin?: "configuration" | "sample" | "unknown";
  /** Removed: sure (configuration, its sourcetype sampled again without it, or its
   * sourcetype removed too), or only not seen in this sample (or, from an older build, where
   * it came from is not known). */
  firm?: boolean;
  /** Removed: the searches and other objects of this build that still read the field. */
  readers?: Entity[];
  /** Added: classified as sensitive. */
  sensitive?: boolean;
  /** Added: sensitive, in an object none of whose other fields was. */
  spread?: boolean;
}

export interface SchemaChanges {
  added: FieldChange[];
  removed: FieldChange[];
  typed: FieldChange[];
  holders: { holder: FieldHolder; added: number; removed: number; typed: number; breaks: number }[];
  /** A list was cut at SCHEMA_LIST_CAP (the By object counts are of every change). */
  capped: boolean;
  /** The range ends before the latest build: readers, samples and classifications are the
   * latest build's. */
  notLatest: boolean;
  /** Modified objects whose settings before and after were not kept: type changes and
   * field list changes of these are not known. */
  noDetails: number;
}

/** "sourcetype/field" split at the last slash (field names have none). */
function splitFieldName(name: string): [string, string] {
  const at = name.lastIndexOf("/");
  return at < 0 ? ["", name] : [name.slice(0, at), name.slice(at + 1)];
}

const typeWord = (v: unknown): string | undefined => (v === true ? "number" : v === false ? "text" : v === undefined || v === null ? undefined : String(v));

/** Per catalog: sourcetypes sampled in this build (some field of theirs carries sample
 * measurements), by "instance:sourcetype", and the sourcetype fields by holder. */
const sampledIndex = new WeakMap<Catalog, { sampled: Set<string>; fields: Map<string, Entity[]> }>();

function fieldIndex(catalog: Catalog) {
  let x = sampledIndex.get(catalog);
  if (x) return x;
  const sampled = new Set<string>();
  const fields = new Map<string, Entity[]>();
  for (const e of catalog.ofType("field")) {
    const p = (e.properties ?? {}) as Record<string, unknown>;
    const st = typeof p.sourcetype === "string" ? p.sourcetype : splitFieldName(e.name)[0];
    const k = `${e.instance}:${st}`;
    if (p.observed !== undefined || (p.definedIn !== "configuration" && p.numeric !== undefined)) sampled.add(k);
    const list = fields.get(k);
    if (list) list.push(e); else fields.set(k, [e]);
  }
  x = { sampled, fields };
  sampledIndex.set(catalog, x);
  return x;
}

/** Objects that use a field by name (their SPL's field lineage), by the source of the
 * fields; worked out once per catalog. */
const usersIndex = new WeakMap<Catalog, Map<string, Entity[]>>();

function usersOfName(catalog: Catalog): Map<string, Entity[]> {
  let m = usersIndex.get(catalog);
  if (m) return m;
  m = new Map();
  for (const e of catalog.entities) {
    for (const u of e.lineage?.fields?.used ?? []) {
      const list = m.get(u.name);
      if (list) { if (list[list.length - 1] !== e) list.push(e); } else m.set(u.name, [e]);
    }
  }
  usersIndex.set(catalog, m);
  return m;
}

/** What reads an object directly (reads, uses and the like, into it). */
function readsInto(catalog: Catalog, id: string): Set<string> {
  const out = new Set<string>();
  catalog.eachEdge(id, false, (edge) => {
    if (edge.type === "reads" || edge.type === "uses" || edge.type === "mapsTo") out.add(edge.from);
  });
  return out;
}

/**
 * The objects of this build that still read a field of a sourcetype: their SPL uses the
 * field on events, and they read the sourcetype, or (naming no sourcetype) an index the
 * sourcetype feeds. The same rule the build links fields to searches with.
 */
export function sourcetypeFieldReaders(catalog: Catalog, instance: string, sourcetype: string, field: string): Entity[] {
  const users = (usersOfName(catalog).get(field) ?? []).filter((e) => e.lineage?.fields?.source === "events");
  if (!users.length) return [];
  const stId = `${instance}:sourcetype:${sourcetype}`;
  const fedIndexes = new Set<string>();
  catalog.eachEdgeOfType(stId, true, "feeds", (edge) => { fedIndexes.add(edge.to); });
  const out: Entity[] = [];
  for (const e of users) {
    let direct = false, namesSourcetype = false, viaIndex = false;
    catalog.eachEdgeOfType(e.id, true, "reads", (edge) => {
      const t = edge.to.split(":")[1];
      if (t === "sourcetype") { namesSourcetype = true; if (edge.to === stId) direct = true; }
      else if (t === "index" && fedIndexes.has(edge.to)) viaIndex = true;
    });
    // A search naming sourcetypes reads only those: an index it also reads does not count.
    if (direct || (!namesSourcetype && viaIndex)) out.push(e);
  }
  return out.sort((a, b) => inOrder(a.displayName ?? a.name, b.displayName ?? b.name));
}

/** The objects that read a lookup, collection or dataset and use the field by name. */
function holderFieldReaders(catalog: Catalog, holderId: string, field: string): Entity[] {
  const users = usersOfName(catalog).get(field) ?? [];
  if (!users.length) return [];
  const readers = readsInto(catalog, holderId);
  return users.filter((e) => readers.has(e.id)).sort((a, b) => inOrder(a.displayName ?? a.name, b.displayName ?? b.name));
}

/** A field list's names (strings, or objects with a name); a dict of name to type keeps its types. */
function fieldList(v: unknown): Map<string, string | undefined> | undefined {
  let x = v;
  if (typeof x === "string") {
    const s = x.trim();
    if (!(s.startsWith("[") || s.startsWith("{"))) return undefined;
    try { x = JSON.parse(s); } catch { return undefined; }
  }
  if (x === null || x === undefined) return new Map();
  if (Array.isArray(x)) {
    const out = new Map<string, string | undefined>();
    for (const item of x) {
      if (typeof item === "string") out.set(item, undefined);
      else if (item && typeof item === "object" && typeof (item as { name?: unknown }).name === "string") {
        const it = item as { name: string; type?: unknown };
        out.set(it.name, it.type === undefined ? undefined : String(it.type));
      }
    }
    return out;
  }
  if (typeof x === "object") return new Map(Object.entries(x as Record<string, unknown>).map(([k, t]) => [k, t === undefined || t === null ? undefined : String(t)]));
  return undefined;
}

/** A holder's field list change: added, removed and retyped field names. */
function listDrift(row: DiffRow): { added: string[]; removed: string[]; typed: [string, string | undefined, string | undefined][] } | undefined {
  const before = fieldList(row.before), after = fieldList(row.after);
  if (before && after) {
    const added = [...after.keys()].filter((k) => !before.has(k));
    const removed = [...before.keys()].filter((k) => !after.has(k));
    const typed: [string, string | undefined, string | undefined][] = [];
    for (const [k, t] of after) if (before.has(k) && before.get(k) !== t) typed.push([k, before.get(k), t]);
    // A list cut short in the build's diff shows fewer names than the items it recorded.
    const items = listChange(row);
    if (items && (row.added || row.removed)) {
      for (const x of items.added) if (!added.includes(String(x))) added.push(String(x));
      for (const x of items.removed) if (!removed.includes(String(x))) removed.push(String(x));
    }
    return { added, removed, typed };
  }
  const items = listChange(row);
  if (!items) return undefined;
  return { added: items.added.map(String), removed: items.removed.map(String), typed: [] };
}

/** The Schemas view over a range of builds (combineChanges' result); latest is false when
 * the range ends before the latest build. */
export function schemaChanges(catalog: Catalog, changes: RangeChanges, latest = true): SchemaChanges {
  const idx = fieldIndex(catalog);
  const holders = new Map<string, FieldHolder>();
  const stHolder = (instance: string, st: string): FieldHolder => {
    const key = `${instance}:sourcetype:${st}`;
    let h = holders.get(key);
    if (!h) holders.set(key, (h = { key, type: "sourcetype", name: st, stack: instance, entity: catalog.byId.get(key) }));
    return h;
  };
  const objHolder = (id: string): FieldHolder => {
    let h = holders.get(id);
    if (!h) {
      const e = catalog.byId.get(id);
      const [inst = "", type = "", ...rest] = id.split(":");
      holders.set(id, (h = { key: id, type: e?.type ?? type, name: e ? e.displayName ?? e.name : rest.join(":"), stack: e?.instance ?? inst, entity: e }));
    }
    return h;
  };
  const added: FieldChange[] = [], removed: FieldChange[] = [], typed: FieldChange[] = [];
  const addedIds = new Set<string>();

  for (const id of changes.added) {
    const e = catalog.byId.get(id);
    if (!e || e.type !== "field") continue;
    const p = (e.properties ?? {}) as Record<string, unknown>;
    const [stName, fname] = splitFieldName(e.name);
    const st = typeof p.sourcetype === "string" ? p.sourcetype : stName;
    addedIds.add(id);
    added.push({ holder: stHolder(e.instance, st), field: typeof p.field === "string" ? p.field : fname, id, kind: "added", after: typeWord(p.numeric), sensitive: isSensitive(e) });
  }
  // Sensitive spread: a classified field in an object none of whose other fields (that were
  // there before) is classified. Fields removed from it in the range were there before too: a
  // sensitive one removed (user renamed username), or one from an older build that does not
  // say, means it may have had one.
  const removedClassified = new Set<string>();
  const removedSourcetypes = new Set<string>();
  for (const rec of changes.removed) {
    if (rec.type === "sourcetype") removedSourcetypes.add(rec.id);
    if (rec.type !== "field") continue;
    if (rec.sensitive || rec.sampled === undefined) {
      const [inst] = rec.id.split(":", 1);
      removedClassified.add(`${inst}:${splitFieldName(rec.name)[0]}`);
    }
  }
  for (const c of added) {
    if (!c.sensitive) continue;
    const k = `${c.holder.stack}:${c.holder.name}`;
    const others = (idx.fields.get(k) ?? []).filter((f) => !addedIds.has(f.id));
    c.spread = !others.some(isSensitive) && !removedClassified.has(k);
  }

  for (const rec of changes.removed) {
    if (rec.type !== "field") continue;
    const [inst] = rec.id.split(":", 1);
    const [st, fname] = splitFieldName(rec.name);
    const h = stHolder(inst, st);
    const origin = rec.sampled === false ? "configuration" : rec.sampled === true ? "sample" : "unknown";
    // A sampled field was in the earlier sample, so its sourcetype was sampled then: sure
    // when it was sampled again now (without the field), or the sourcetype is gone too. Where
    // an older build's field came from is not known: sure only in those two cases.
    const firm = origin === "configuration" || removedSourcetypes.has(`${inst}:sourcetype:${st}`) || idx.sampled.has(`${inst}:${st}`);
    removed.push({ holder: h, field: fname, id: rec.id, kind: "removed", origin, firm, readers: sourcetypeFieldReaders(catalog, inst, st, fname) });
  }

  let noDetails = 0;
  for (const id of changes.modified) {
    const e = catalog.byId.get(id);
    const type = e?.type ?? id.split(":")[1];
    if (type !== "field" && !LIST_TYPES.has(type)) continue;
    const rows = changes.details[id];
    if (!rows) { noDetails++; continue; }
    if (type === "field") {
      const r = rows.find((x) => x.key === "properties.numeric");
      if (!r) continue;
      const p = (e?.properties ?? {}) as Record<string, unknown>;
      const [stName, fname] = splitFieldName(e?.name ?? id.split(":").slice(2).join(":"));
      const st = typeof p.sourcetype === "string" ? p.sourcetype : stName;
      typed.push({ holder: stHolder(e?.instance ?? id.split(":")[0], st), field: typeof p.field === "string" ? p.field : fname, id, kind: "type", before: typeWord(r.before) ?? "unknown", after: typeWord(r.after) ?? "unknown" });
      continue;
    }
    const r = rows.find((x) => x.key === "properties.fields");
    if (!r) continue;
    const d = listDrift(r);
    if (!d) continue;
    const h = objHolder(id);
    for (const f of d.added) added.push({ holder: h, field: f, kind: "added" });
    for (const f of d.removed) removed.push({ holder: h, field: f, kind: "removed", origin: "configuration", firm: true, readers: holderFieldReaders(catalog, id, f) });
    for (const [f, b, a] of d.typed) typed.push({ holder: h, field: f, kind: "type", before: b ?? "unknown", after: a ?? "unknown" });
  }

  const order = (a: FieldChange, b: FieldChange) => inOrder(a.holder.name, b.holder.name) || inOrder(a.holder.stack, b.holder.stack) || inOrder(a.field, b.field);
  // Breaking removals first, then the rest by object and field.
  removed.sort((a, b) => Number(!(a.readers?.length && a.firm)) - Number(!(b.readers?.length && b.firm)) || order(a, b));
  added.sort((a, b) => Number(!a.spread) - Number(!b.spread) || order(a, b));
  typed.sort(order);
  const capped = added.length > SCHEMA_LIST_CAP || removed.length > SCHEMA_LIST_CAP || typed.length > SCHEMA_LIST_CAP;
  const cut = <T,>(xs: T[]) => xs.slice(0, SCHEMA_LIST_CAP);
  const out = { added: cut(added), removed: cut(removed), typed: cut(typed) };
  // Counted before the lists are cut.
  const counts = new Map<string, SchemaChanges["holders"][number]>();
  const count = (c: FieldChange) => {
    let x = counts.get(c.holder.key);
    if (!x) counts.set(c.holder.key, (x = { holder: c.holder, added: 0, removed: 0, typed: 0, breaks: 0 }));
    return x;
  };
  for (const c of added) count(c).added++;
  // Only a sure removal breaks what reads it.
  for (const c of removed) { const x = count(c); x.removed++; if (c.firm && c.readers?.length) x.breaks += c.readers.length; }
  for (const c of typed) count(c).typed++;
  return {
    ...out,
    holders: [...counts.values()].sort((a, b) => b.breaks - a.breaks || (b.added + b.removed + b.typed) - (a.added + a.removed + a.typed) || inOrder(a.holder.name, b.holder.name)),
    capped,
    notLatest: !latest,
    noDetails,
  };
}

/** Types counted as searches in "breaks N searches"; any other reader makes it "readers". */
const SEARCH_TYPES: ReadonlySet<string> = new Set(["savedSearch", "correlationSearch", "adhocSearch"]);

/** The words a removed field is marked with. */
export function removedMark(c: FieldChange): string {
  if (!c.firm) return c.origin === "unknown" ? "origin not known" : "not seen in this sample";
  const list = c.readers ?? [];
  const n = list.length;
  if (!n) return "";
  return list.every((e) => SEARCH_TYPES.has(e.type)) ? `breaks ${n} search${n === 1 ? "" : "es"}` : `breaks ${n} reader${n === 1 ? "" : "s"}`;
}
