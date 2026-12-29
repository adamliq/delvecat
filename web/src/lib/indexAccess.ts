/**
 * Who can search an index: the roles that grant it (themselves or through a role they
 * import), the users holding those roles, and the roles that deny it. For every index, not
 * only those classified sensitive, and as users × indexes for an access review. Worked out
 * from the role matrix (lib/accessMatrix.ts) and the users' memberOf links.
 */
import type { Entity } from "../generated/catalog";
import { accessMatrix, roleDenies, type AccessMatrix, type Cell } from "./accessMatrix";
import type { Catalog } from "./catalog";
import { inOrder } from "./order";

const matrices = new WeakMap<Catalog, Map<string, AccessMatrix>>();

/** The role matrix of one stack, made once per catalog. */
export function stackMatrix(catalog: Catalog, instance: string): AccessMatrix {
  let m = matrices.get(catalog);
  if (!m) matrices.set(catalog, (m = new Map()));
  let x = m.get(instance);
  if (!x) m.set(instance, (x = accessMatrix(catalog, instance)));
  return x;
}

/** Role id → the users holding it (memberOf), once per catalog. Identity groups are memberOf
 * roles too, but they are not users. */
const holders = new WeakMap<Catalog, Map<string, Entity[]>>();
export function roleHolders(catalog: Catalog): Map<string, Entity[]> {
  let m = holders.get(catalog);
  if (m) return m;
  m = new Map();
  for (const u of catalog.ofType("user")) {
    for (const x of catalog.edgesFrom(u.id)) {
      if (x.type !== "memberOf") continue;
      let list = m.get(x.to);
      if (!list) m.set(x.to, (list = []));
      list.push(u);
    }
  }
  holders.set(catalog, m);
  return m;
}

export interface RoleAccess {
  role: Entity;
  how: Cell;
  /** For "inherited": the imported roles that grant it. */
  via: string[];
  /** The role has a search filter (srchFilter): it sees only part of the index. */
  filtered: boolean;
  users: Entity[];
}

export interface IndexAccess {
  roles: RoleAccess[];
  /** Users who can search it, each with the roles that let them. */
  users: { user: Entity; roles: string[] }[];
  /** Users a granting role would let in but another role they hold denies it (a disallow
   * in any of a user's roles wins), with the roles that deny it. */
  deniedUsers: { user: Entity; roles: string[] }[];
}

const filterOf = (r: Entity) => String((r.properties as { srchFilter?: unknown } | undefined)?.srchFilter ?? "").trim();

export function indexAccess(catalog: Catalog, index: Entity): IndexAccess {
  const m = stackMatrix(catalog, index.instance);
  const members = roleHolders(catalog);
  const roles: RoleAccess[] = [];
  const users = new Map<string, { user: Entity; roles: string[] }>();
  for (const role of m.roles) {
    const how = m.cells.get(role.id)?.get(index.id);
    if (!how) continue;
    const f = filterOf(role);
    const held = members.get(role.id) ?? [];
    roles.push({ role, how, via: m.via.get(role.id)?.get(index.id) ?? [], filtered: f !== "" && f !== "*", users: held });
    if (how === "denied") continue;
    for (const u of held) {
      const had = users.get(u.id) ?? { user: u, roles: [] };
      had.roles.push(role.name);
      users.set(u.id, had);
    }
  }
  // A role that denies it shuts out every user holding it, whatever their other roles grant.
  const deniedUsers: { user: Entity; roles: string[] }[] = [];
  const denying = m.roles.filter((r) => roleDenies(r, index.name));
  for (const [id, had] of users) {
    const by = denying.filter((r) => (members.get(r.id) ?? []).some((u) => u.id === id)).map((r) => r.name);
    if (!by.length) continue;
    users.delete(id);
    deniedUsers.push({ user: had.user, roles: by });
  }
  const rank: Record<Cell, number> = { direct: 0, inherited: 1, denied: 2 };
  roles.sort((a, b) => rank[a.how] - rank[b.how] || inOrder(a.role.name, b.role.name));
  const byName = (a: { user: Entity }, b: { user: Entity }) => inOrder(a.user.name, b.user.name);
  return { roles, users: [...users.values()].sort(byName), deniedUsers: deniedUsers.sort(byName) };
}

export interface UserMatrix {
  users: Entity[];
  indexes: Entity[];
  /** user id → index id → how: "direct" when a role it holds grants it and none denies it,
   * "denied" when a role it holds denies it (a disallow wins over another role's allow, as
   * in Splunk). */
  cells: Map<string, Map<string, Cell>>;
  /** user id → index id → the roles it holds that grant it (or deny it). */
  via: Map<string, Map<string, string[]>>;
}

/** Users × indexes of one stack, from the role matrix: a user can search what any role it
 * holds can, unless any role it holds denies it (Splunk combines a user's roles, and
 * srchIndexesDisallowed in one wins over srchIndexesAllowed in another). */
export function userMatrix(catalog: Catalog, m: AccessMatrix): UserMatrix {
  const members = roleHolders(catalog);
  const cells = new Map<string, Map<string, Cell>>();
  const via = new Map<string, Map<string, string[]>>();
  const users = new Map<string, Entity>();
  const held = new Map<string, Entity[]>();
  for (const role of m.roles) {
    for (const u of members.get(role.id) ?? []) {
      users.set(u.id, u);
      let list = held.get(u.id);
      if (!list) held.set(u.id, (list = []));
      list.push(role);
    }
  }
  const names = new Map(m.indexes.map((ix) => [ix.id, ix.name]));
  for (const [uid, roles] of held) {
    const grants = new Map<string, string[]>();
    const shown = new Set<string>(); // indexes some role it holds grants or is denied
    for (const role of roles) {
      for (const [ix, c] of m.cells.get(role.id) ?? []) {
        shown.add(ix);
        if (c === "denied") continue;
        const g = grants.get(ix);
        if (g) g.push(role.name);
        else grants.set(ix, [role.name]);
      }
    }
    const row = new Map<string, Cell>(), why = new Map<string, string[]>();
    for (const ix of shown) {
      const name = names.get(ix);
      const deny = name === undefined ? [] : roles.filter((r) => roleDenies(r, name)).map((r) => r.name);
      if (deny.length || !grants.has(ix)) { row.set(ix, "denied"); why.set(ix, deny); }
      else { row.set(ix, "direct"); why.set(ix, grants.get(ix)!); }
    }
    cells.set(uid, row);
    via.set(uid, why);
  }
  const reach = (id: string) => [...(cells.get(id)?.values() ?? [])].filter((c) => c !== "denied").length;
  return {
    users: [...users.values()].sort((a, b) => reach(b.id) - reach(a.id) || inOrder(a.name, b.name)),
    indexes: m.indexes,
    cells,
    via,
  };
}

/** Rows for an access-review CSV: one per user and index it can search, with the roles. */
export function userAccessRows(um: UserMatrix): (string | number)[][] {
  const header = ["User", "Index", "Access", "Through roles"];
  const rows: (string | number)[][] = [header];
  const names = new Map(um.indexes.map((ix) => [ix.id, ix.name]));
  for (const u of um.users) {
    for (const [ix, c] of um.cells.get(u.id) ?? []) {
      rows.push([u.name, names.get(ix) ?? ix, c === "denied" ? "denied" : "can search", (um.via.get(u.id)?.get(ix) ?? []).join(" ")]);
    }
  }
  return rows;
}

/** Rows for the role matrix CSV: one per role and index it can search or is denied. */
export function roleAccessRows(m: AccessMatrix): (string | number)[][] {
  const words: Record<Cell, string> = { direct: "grants it itself", inherited: "from an imported role", denied: "denied" };
  const rows: (string | number)[][] = [["Role", "Index", "Access", "Through roles"]];
  const names = new Map(m.indexes.map((ix) => [ix.id, ix.name]));
  for (const r of m.roles) {
    for (const [ix, c] of m.cells.get(r.id) ?? []) rows.push([r.name, names.get(ix) ?? ix, words[c], (m.via.get(r.id)?.get(ix) ?? []).join(" ")]);
  }
  return rows;
}
