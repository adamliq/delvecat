import type { Entity, GlossaryTerm } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { fieldName } from "./fieldLineage";
import { fieldType } from "./schema";

/** Glossary terms of a field: annotated on it, or a term that lists its name. */
export function termsOfField(catalog: Catalog, f: Entity): string[] {
  const out = new Set(f.annotations?.glossaryTerms ?? []);
  const name = fieldName(f);
  for (const t of catalog.bundle.glossary ?? []) if (t.fields?.includes(name)) out.add(t.term);
  return [...out];
}

/** Every field in the catalog that carries a term. */
export function fieldsOfTerm(catalog: Catalog, term: GlossaryTerm): Entity[] {
  const names = new Set(term.fields ?? []);
  const labels = [term.term, ...(term.synonyms ?? [])].map((n) => n.toLowerCase());
  return catalog.ofType("field").filter((e) => (
    names.has(fieldName(e)) || (e.annotations?.glossaryTerms ?? []).some((t) => labels.includes(t.toLowerCase()))
  ));
}

/** Fields that carry a term, with the field names typed differently across sourcetypes. */
export function termFields(catalog: Catalog, def: GlossaryTerm) {
  const fields = fieldsOfTerm(catalog, def).sort((a, b) => fieldName(a).localeCompare(fieldName(b)) || a.name.localeCompare(b.name));
  const types = new Map<string, Set<string>>();
  for (const f of fields) {
    const t = fieldType(f);
    if (t !== "unknown") types.set(fieldName(f), (types.get(fieldName(f)) ?? new Set()).add(t));
  }
  const inconsistent = [...types.entries()].filter(([, t]) => t.size > 1).map(([n]) => n);
  return { fields, inconsistent, sourcetypes: new Set(fields.map((f) => String((f.properties as { sourcetype?: string })?.sourcetype))) };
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
  tf: ReturnType<typeof termFields>;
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
