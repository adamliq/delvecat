/**
 * Showback: license, disk and events by domain, data product or owner team, from the
 * annotations next to the index figures the build already reads. An index carries its own
 * annotation; an index without one is split among its sourcetypes by their share of its
 * events, each counted where its own annotation puts it, and what is left goes to
 * "Unassigned". An object with several owners or products is split evenly among them.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { FlowIndex } from "./dataFlow";
import { indexFacts } from "./dataSize";
import { dataProducts } from "./domains";
import { inOrder } from "./order";

export type ShowbackBy = "domain" | "owner" | "product";

export const SHOWBACK_BY: { id: ShowbackBy; label: string }[] = [
  { id: "domain", label: "Domain" },
  { id: "owner", label: "Owner team" },
  { id: "product", label: "Data product" },
];

/** The bucket for data no annotation assigns. */
export const UNASSIGNED = "Unassigned";

export interface ShowbackRow {
  name: string;
  diskMB: number;
  licenceMBPerDay: number;
  perDay: number;
  stored: number;
  /** Indexes counted here, whole or in part. */
  indexes: number;
  /** Part of the figures is split from an index by its sourcetypes' share of events. */
  estimated: boolean;
}

/** Data product names for each object id, from both the products' asset lists and the
 * objects' own dataProducts annotation (made once per catalog). */
const productMaps = new WeakMap<Catalog, Map<string, string[]>>();
function productsById(catalog: Catalog): Map<string, string[]> {
  let m = productMaps.get(catalog);
  if (m) return m;
  m = new Map();
  const add = (id: string, p: string) => {
    const list = m!.get(id) ?? [];
    if (!list.includes(p)) list.push(p);
    m!.set(id, list);
  };
  for (const p of dataProducts(catalog)) for (const id of p.assets) add(id, p.name);
  productMaps.set(catalog, m);
  return m;
}

/** The groups an object belongs to by this choice (empty: not assigned). */
export function groupsOf(catalog: Catalog, e: Entity, by: ShowbackBy): string[] {
  const a = e.annotations;
  if (by === "domain") return a?.domain ? [a.domain] : [];
  if (by === "owner") return a?.owners?.filter(Boolean) ?? [];
  const own = a?.dataProducts ?? [];
  const listed = productsById(catalog).get(e.id) ?? [];
  return [...new Set([...own, ...listed])];
}

/** Totals per group, largest license first, "Unassigned" last. Another stack's copy of an
 * index on the same indexer cluster is left out (its main row counts it). */
export function showback(catalog: Catalog, flows: FlowIndex[], by: ShowbackBy, opts: { internal?: boolean } = {}): ShowbackRow[] {
  const rows = new Map<string, ShowbackRow & { ids: Set<string> }>();
  const add = (name: string, share: number, fi: FlowIndex, f: ReturnType<typeof indexFacts>, estimated: boolean) => {
    let r = rows.get(name);
    if (!r) rows.set(name, (r = { name, diskMB: 0, licenceMBPerDay: 0, perDay: 0, stored: 0, indexes: 0, estimated: false, ids: new Set() }));
    r.diskMB += (f.diskMB ?? 0) * share;
    r.licenceMBPerDay += (f.licenceMBPerDay ?? 0) * share;
    r.perDay += f.perDay * share;
    r.stored += (f.stored ?? 0) * share;
    r.ids.add(fi.index.id);
    r.estimated ||= estimated;
  };
  for (const fi of flows) {
    if (fi.copyOf || (fi.internal && !opts.internal)) continue;
    const f = indexFacts(fi);
    // Another stack's view of the same index may carry the annotation instead.
    const own = [...new Set([fi.index, ...(fi.copies ?? [])].flatMap((x) => groupsOf(catalog, x, by)))];
    if (own.length) {
      for (const g of own) add(g, 1 / own.length, fi, f, false);
      continue;
    }
    // Split by the sourcetypes' share of the index's events.
    let total = 0;
    for (const s of fi.sourcetypes) total += s.perDay > 0 ? s.perDay : 0;
    if (!(total > 0)) { add(UNASSIGNED, 1, fi, f, false); continue; }
    let left = 1;
    for (const s of fi.sourcetypes) {
      if (!(s.perDay > 0)) continue;
      const gs = groupsOf(catalog, s.st, by);
      if (!gs.length) continue;
      const share = s.perDay / total;
      left -= share;
      for (const g of gs) add(g, share / gs.length, fi, f, true);
    }
    if (left > 1e-9) add(UNASSIGNED, left, fi, f, left < 1);
  }
  return [...rows.values()]
    .map(({ ids, ...r }) => ({ ...r, indexes: ids.size }))
    .sort((a, b) => Number(a.name === UNASSIGNED) - Number(b.name === UNASSIGNED) || b.licenceMBPerDay - a.licenceMBPerDay || b.diskMB - a.diskMB || inOrder(a.name, b.name));
}

/** One group's totals, several groups summed (a domain with its sub-domains). */
export function totalOf(rows: ShowbackRow[], names: Set<string>): ShowbackRow | undefined {
  const mine = rows.filter((r) => names.has(r.name));
  if (!mine.length) return undefined;
  return mine.reduce((a, r) => ({
    name: a.name, diskMB: a.diskMB + r.diskMB, licenceMBPerDay: a.licenceMBPerDay + r.licenceMBPerDay, perDay: a.perDay + r.perDay,
    stored: a.stored + r.stored, indexes: a.indexes + r.indexes, estimated: a.estimated || r.estimated,
  }), { name: [...names][0], diskMB: 0, licenceMBPerDay: 0, perDay: 0, stored: 0, indexes: 0, estimated: false });
}
