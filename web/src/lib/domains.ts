import type { Entity } from "../generated/catalog";
import { effectiveDescription } from "./annotate";
import type { Catalog } from "./catalog";
import { flow } from "./lineage";

export type Domain = NonNullable<Catalog["bundle"]["domains"]>[number];
export type DataProduct = NonNullable<Catalog["bundle"]["dataProducts"]>[number];

export const domainOf = (e: Entity) => e.annotations?.domain;

export function domains(catalog: Catalog): Domain[] {
  return catalog.bundle.domains ?? [];
}

export function dataProducts(catalog: Catalog): DataProduct[] {
  return catalog.bundle.dataProducts ?? [];
}

/** Objects by domain, and the domains' tree: one pass over the objects, once per catalog. */
export interface DomainIndex {
  /** Objects assigned to each domain itself (not its sub-domains), in catalog order. */
  own: Map<string, Entity[]>;
  /** Objects with no domain. */
  unassigned: number;
  /** The domain and every sub-domain below it (cycle-safe). */
  subtree(name: string): Set<string>;
  /** Objects in the domain and its sub-domains. */
  assets(name: string): Entity[];
}

const indexes = new WeakMap<Catalog, DomainIndex>();

export function domainIndex(catalog: Catalog): DomainIndex {
  let idx = indexes.get(catalog);
  if (idx) return idx;
  const own = new Map<string, Entity[]>();
  let unassigned = 0;
  for (const e of catalog.entities) {
    const d = domainOf(e);
    if (!d) { unassigned++; continue; }
    const list = own.get(d);
    if (list) list.push(e);
    else own.set(d, [e]);
  }
  const children = new Map<string, string[]>();
  for (const d of domains(catalog)) {
    if (!d.parent) continue;
    const list = children.get(d.parent);
    if (list) list.push(d.name);
    else children.set(d.parent, [d.name]);
  }
  const trees = new Map<string, Set<string>>();
  const subtree = (name: string) => {
    let out = trees.get(name);
    if (out) return out;
    out = new Set([name]);
    const todo = [name];
    while (todo.length) for (const c of children.get(todo.pop()!) ?? []) if (!out.has(c)) { out.add(c); todo.push(c); }
    trees.set(name, out);
    return out;
  };
  const withSub = new Map<string, Entity[]>();
  const assets = (name: string) => {
    let out = withSub.get(name);
    if (!out) {
      const names = subtree(name);
      out = names.size === 1 ? (own.get(name) ?? []) : [...names].flatMap((n) => own.get(n) ?? []);
      withSub.set(name, out);
    }
    return out;
  };
  idx = { own, unassigned, subtree, assets };
  indexes.set(catalog, idx);
  return idx;
}

/**
 * The domain and every sub-domain below it (cycle-safe).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function subtree(catalog: Catalog, name: string): Set<string> {
  return domainIndex(catalog).subtree(name);
}

/** @internal Exported for its tests: production code does not call it (knip --production). */
export function domainAssets(catalog: Catalog, name: string, includeSub = true): Entity[] {
  const idx = domainIndex(catalog);
  return includeSub ? idx.assets(name) : (idx.own.get(name) ?? []);
}

export function productAssets(catalog: Catalog, product: DataProduct): Entity[] {
  return product.assets.map((id) => catalog.byId.get(id)).filter((e): e is Entity => Boolean(e));
}

export interface Rollup {
  total: number;
  critical: number;
  warning: number;
  sensitive: number;
  unused: number;
  undocumented: number;
  atRisk: number;
  owned: number;
}

/** Health, sensitivity, cleanup and documentation counts for a set of assets. */
export function rollup(entities: Entity[], risk?: Map<string, unknown>): Rollup {
  const r: Rollup = { total: entities.length, critical: 0, warning: 0, sensitive: 0, unused: 0, undocumented: 0, atRisk: 0, owned: 0 };
  for (const e of entities) {
    if (risk?.has(e.id)) r.atRisk++;
    if (e.health?.status === "critical") r.critical++;
    if (e.health?.status === "warning") r.warning++;
    const gov = e.governance as { classifications?: { sensitive: boolean }[] } | undefined;
    if (gov?.classifications?.some((c) => c.sensitive)) r.sensitive++;
    if (e.usage?.unused && !e.usage.builtin) r.unused++;
    if (!effectiveDescription(e)) r.undocumented++;
    if (e.annotations?.owners?.length) r.owned++;
  }
  return r;
}

type Flow = ReturnType<typeof flow>;
const names = new Intl.Collator();

/** What a data product depends on (directly upstream, outside it) and who uses it
 * (directly downstream, outside it): its boundary. Pass the flow index when it is already
 * at hand (built in the background with flowLater). */
export function boundary(catalog: Catalog, product: DataProduct, f: Flow = flow(catalog)): { inputs: Entity[]; consumers: Entity[] } {
  const inside = new Set(product.assets);
  const inputs = new Set<string>();
  const consumers = new Set<string>();
  for (const id of inside) {
    for (const e of f.up.get(id) ?? []) if (!inside.has(e.from)) inputs.add(e.from);
    for (const e of f.down.get(id) ?? []) if (!inside.has(e.to)) consumers.add(e.to);
  }
  const resolve = (ids: Set<string>) =>
    [...ids].map((i) => catalog.byId.get(i)).filter((e): e is Entity => Boolean(e))
      .sort((a, b) => names.compare(a.type, b.type) || names.compare(a.name, b.name));
  return { inputs: resolve(inputs), consumers: resolve(consumers) };
}
