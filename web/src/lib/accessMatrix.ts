/**
 * Which roles can search which indexes, as a matrix: each cell says whether the role grants
 * the index itself (its own srchIndexesAllowed), gets it from a role it imports, or is
 * denied it (srchIndexesDisallowed). The catalog's grantsAccess links (role to index, the
 * inherited ones included) say who has access; the roles' own settings say why.
 *
 * A node-link drawing of the same thing crosses itself hundreds of times (the review counted
 * 664 crossings on the demo); a matrix has none.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { inOrder } from "./order";

export type Cell = "direct" | "inherited" | "denied";

export interface AccessMatrix {
  roles: Entity[];
  indexes: Entity[];
  /** role id → index id → how. */
  cells: Map<string, Map<string, Cell>>;
  /** role id → index id → the imported roles that grant it (for "inherited"). */
  via: Map<string, Map<string, string[]>>;
}

const list = (e: Entity, k: string): string[] => {
  const v = (e.properties as Record<string, unknown> | undefined)?.[k];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
};

/** Whether an index name matches a Splunk index pattern: "*" alone is every index not
 * starting with "_" (as Splunk reads srchIndexesAllowed); other patterns are globs. */
export function indexMatches(pattern: string, name: string): boolean {
  if (pattern === "*") return !name.startsWith("_");
  const re = new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i");
  return re.test(name);
}
const anyMatch = (patterns: string[], name: string) => patterns.some((p) => indexMatches(p, name));

/** Whether a role's own or imported srchIndexesDisallowed names an index. Splunk combines a
 * user's roles and a disallow in any of them wins over an allow in another. */
export function roleDenies(role: Entity, name: string): boolean {
  return anyMatch([...list(role, "srchIndexesDisallowed"), ...list(role, "importedSrchIndexesDisallowed")], name);
}

/** The matrix for one stack (every stack when none is given). */
export function accessMatrix(catalog: Catalog, instance?: string): AccessMatrix {
  const inStack = (e: Entity) => !instance || e.instance === instance;
  // By type (kept by the catalog), not a pass over every object.
  const roles = catalog.ofType("role").filter(inStack);
  const indexes = new Map(catalog.ofType("index").filter(inStack).map((e) => [e.id, e]));
  const cells = new Map<string, Map<string, Cell>>();
  const via = new Map<string, Map<string, string[]>>();
  // The roles a role imports, all the way up (role inherits role).
  const imported = (id: string): Entity[] => {
    const out = new Map<string, Entity>();
    const stack = [id];
    while (stack.length) {
      for (const x of catalog.edgesFrom(stack.pop()!)) {
        if (x.type !== "inherits" || out.has(x.to) || x.to === id) continue;
        const r = catalog.byId.get(x.to);
        if (r) { out.set(r.id, r); stack.push(r.id); }
      }
    }
    return [...out.values()];
  };
  for (const role of roles) {
    const row = new Map<string, Cell>();
    const why = new Map<string, string[]>();
    const own = list(role, "srchIndexesAllowed");
    const denied = [...list(role, "srchIndexesDisallowed"), ...list(role, "importedSrchIndexesDisallowed")];
    const ups = imported(role.id);
    for (const x of catalog.edgesFrom(role.id)) {
      if (x.type !== "grantsAccess") continue;
      const ix = indexes.get(x.to);
      if (!ix) continue;
      if (anyMatch(own, ix.name)) row.set(ix.id, "direct");
      else {
        row.set(ix.id, "inherited");
        why.set(ix.id, ups.filter((r) => anyMatch(list(r, "srchIndexesAllowed"), ix.name)).map((r) => r.name));
      }
    }
    // Denied: a disallowed pattern names it, though an allowed one would have granted it.
    const allowed = [...own, ...list(role, "importedSrchIndexesAllowed")];
    for (const ix of indexes.values()) if (!row.has(ix.id) && anyMatch(denied, ix.name) && anyMatch(allowed, ix.name)) row.set(ix.id, "denied");
    cells.set(role.id, row);
    via.set(role.id, why);
  }
  const reach = (id: string) => [...(cells.get(id)?.values() ?? [])].filter((c) => c !== "denied").length;
  const byIndex = new Map<string, number>();
  for (const row of cells.values()) for (const [ix, c] of row) if (c !== "denied") byIndex.set(ix, (byIndex.get(ix) ?? 0) + 1);
  return {
    roles: roles.sort((a, b) => reach(b.id) - reach(a.id) || inOrder(a.name, b.name)),
    indexes: [...indexes.values()].sort((a, b) => (byIndex.get(b.id) ?? 0) - (byIndex.get(a.id) ?? 0) || inOrder(a.name, b.name)),
    cells,
    via,
  };
}

export interface FilteredMatrix {
  roles: Entity[];
  indexes: Entity[];
  /** role id → how many indexes it can search (internal ones only when shown). */
  counts: Map<string, number>;
}

/**
 * The roles and indexes shown for a search: a role whose name contains it, or that can
 * search an index whose name does; an index whose name contains it, or that a role whose name
 * does can search. Internal indexes (_…) only when asked. Linear in the cells, so typing in a
 * catalog of hundreds of roles and indexes stays quick.
 */
export function filterMatrix(m: AccessMatrix, q: string, internal: boolean): FilteredMatrix {
  const needle = q.trim().toLowerCase();
  const isInternal = (id: string) => id.includes(":index:_");
  const counts = new Map<string, number>();
  for (const r of m.roles) {
    let n = 0;
    for (const [ix, c] of m.cells.get(r.id) ?? []) if (c !== "denied" && (internal || !isInternal(ix))) n++;
    counts.set(r.id, n);
  }
  if (!needle) {
    return { roles: m.roles, indexes: internal ? m.indexes : m.indexes.filter((ix) => !ix.name.startsWith("_")), counts };
  }
  const indexHit = new Set(m.indexes.filter((ix) => ix.name.toLowerCase().includes(needle)).map((ix) => ix.id));
  const roleHit = new Set(m.roles.filter((r) => r.name.toLowerCase().includes(needle)).map((r) => r.id));
  const roles = m.roles.filter((r) => {
    if (roleHit.has(r.id)) return true;
    for (const ix of m.cells.get(r.id)?.keys() ?? []) if (indexHit.has(ix)) return true;
    return false;
  });
  // Indexes a matching role can search (any cell, as the matrix shows denied ones too).
  const reached = new Set<string>();
  for (const id of roleHit) for (const ix of m.cells.get(id)?.keys() ?? []) reached.add(ix);
  const indexes = m.indexes.filter((ix) => (internal || !ix.name.startsWith("_")) && (indexHit.has(ix.id) || reached.has(ix.id)));
  return { roles, indexes, counts };
}
