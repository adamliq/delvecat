import type { Entity, GlossaryTerm } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { fieldName } from "./fieldLineage";
import { fieldType } from "./schema";

/** Glossary terms of a field: annotated on it, or a term that lists its name. */
export function termsOfField(catalog: Catalog, f: Entity): string[] {
  const out = new Set(f.annotations?.glossaryTerms ?? []);
  for (const t of fieldIndex(catalog).termsByName.get(fieldName(f)) ?? []) out.add(t);
  return [...out];
}

interface FieldIndex {
  /** Field objects by field name. */
  byName: Map<string, Entity[]>;
  /** Field objects by a glossary term annotated on them, in lower case. */
  byTerm: Map<string, Entity[]>;
  /** Each field object's place in the catalog, to list them in catalog order (made when
   * first needed: 200,000 fields on large catalogs). */
  order?: Map<Entity, number>;
  /** Glossary terms by a field name they list. */
  termsByName: Map<string, string[]>;
}

const fieldIndexes = new WeakMap<Catalog, FieldIndex>();

/** The catalog's fields by name and by annotated term, and the glossary's terms by field
 * name: one pass, once per catalog. */
export function fieldIndex(catalog: Catalog): FieldIndex {
  let idx = fieldIndexes.get(catalog);
  if (!idx) {
    idx = { byName: new Map(), byTerm: new Map(), termsByName: new Map() };
    const push = <T,>(m: Map<string, T[]>, k: string, v: T) => {
      const list = m.get(k);
      if (!list) m.set(k, [v]);
      else if (list[list.length - 1] !== v) list.push(v); // the same one again comes straight after
    };
    for (const e of catalog.ofType("field")) {
      push(idx.byName, fieldName(e), e);
      for (const t of e.annotations?.glossaryTerms ?? []) push(idx.byTerm, t.toLowerCase(), e);
    }
    for (const t of catalog.bundle.glossary ?? []) for (const n of t.fields ?? []) push(idx.termsByName, n, t.term);
    fieldIndexes.set(catalog, idx);
  }
  return idx;
}

/** Every field in the catalog that carries a term (in catalog order). */
export function fieldsOfTerm(catalog: Catalog, term: GlossaryTerm): Entity[] {
  const idx = fieldIndex(catalog);
  const found = new Set<Entity>();
  for (const n of term.fields ?? []) for (const e of idx.byName.get(n) ?? []) found.add(e);
  for (const n of [term.term, ...(term.synonyms ?? [])]) for (const e of idx.byTerm.get(n.toLowerCase()) ?? []) found.add(e);
  if (found.size < 2) return [...found];
  const order = (idx.order ??= new Map(catalog.ofType("field").map((e, k) => [e, k])));
  return [...found].sort((a, b) => order.get(a)! - order.get(b)!);
}

const names = new Intl.Collator();

export interface TermFields {
  fields: Entity[];
  /** Field names typed differently across sourcetypes. */
  inconsistent: string[];
  sourcetypes: Set<string>;
}

const termFieldsCache = new WeakMap<Catalog, WeakMap<GlossaryTerm, TermFields>>();

/** Fields that carry a term, with the field names typed differently across sourcetypes;
 * worked out once per term and catalog (the Glossary and the term's page share it). */
export function termFields(catalog: Catalog, def: GlossaryTerm): TermFields {
  let byTerm = termFieldsCache.get(catalog);
  if (!byTerm) termFieldsCache.set(catalog, (byTerm = new WeakMap()));
  const had = byTerm.get(def);
  if (had) return had;
  const fields = fieldsOfTerm(catalog, def).sort((a, b) => names.compare(fieldName(a), fieldName(b)) || names.compare(a.name, b.name));
  const types = new Map<string, Set<string>>();
  for (const f of fields) {
    const t = fieldType(f);
    if (t !== "unknown") types.set(fieldName(f), (types.get(fieldName(f)) ?? new Set()).add(t));
  }
  const inconsistent = [...types.entries()].filter(([, t]) => t.size > 1).map(([n]) => n);
  const out = { fields, inconsistent, sourcetypes: new Set(fields.map((f) => String((f.properties as { sourcetype?: string })?.sourcetype))) };
  byTerm.set(def, out);
  return out;
}

const usage = new WeakMap<Catalog, Map<string, Entity[]>>();

/** Objects annotated with each glossary term (by the term in lower case), once per catalog. */
export function termUsage(catalog: Catalog): Map<string, Entity[]> {
  let map = usage.get(catalog);
  if (!map) {
    map = new Map();
    for (const e of catalog.entities) {
      for (const t of e.annotations?.glossaryTerms ?? []) {
        const key = t.toLowerCase();
        const list = map.get(key);
        if (list) list.push(e);
        else map.set(key, [e]);
      }
    }
    usage.set(catalog, map);
  }
  return map;
}

const sourcetypes = new WeakMap<Catalog, Map<string, Entity>>();

/** The sourcetype of this name (the first, on any stack), from an index made once per catalog. */
export function sourcetypeNamed(catalog: Catalog, name: string): Entity | undefined {
  let byName = sourcetypes.get(catalog);
  if (!byName) {
    byName = new Map();
    for (const e of catalog.ofType("sourcetype")) if (!byName.has(e.name)) byName.set(e.name, e);
    sourcetypes.set(catalog, byName);
  }
  return byName.get(name);
}

export interface TermRow {
  t: GlossaryTerm;
  /** Objects annotated with the term or a synonym. */
  objects: number;
  tf: TermFields;
}

const rowsCache = new WeakMap<Catalog, TermRow[]>();

/** Each glossary term with its use, worked out once per catalog (not on every keystroke in
 * the Glossary's filter box). */
export function glossaryRows(catalog: Catalog): TermRow[] {
  let rows = rowsCache.get(catalog);
  if (!rows) {
    const used = termUsage(catalog);
    const count = (t: GlossaryTerm) =>
      new Set([t.term, ...(t.synonyms ?? [])].flatMap((n) => used.get(n.toLowerCase()) ?? [])).size;
    rows = (catalog.bundle.glossary ?? []).map((t) => ({ t, objects: count(t), tf: termFields(catalog, t) }));
    rowsCache.set(catalog, rows);
  }
  return rows;
}

/** Orders glossary terms by owner, A to Z, with the unowned ones last. (A "~" fallback does
 * not do it: Intl.Collator puts punctuation before letters.) */
export function compareOwners(a: string | undefined, b: string | undefined, collator: Intl.Collator): number {
  if (!a !== !b) return a ? -1 : 1;
  return a && b ? collator.compare(a, b) : 0;
}
