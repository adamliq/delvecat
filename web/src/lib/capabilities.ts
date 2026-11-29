import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

type RoleProps = { capabilities?: string[]; importedCapabilities?: string[] };
const props = (r: Entity) => (r.properties ?? {}) as RoleProps;

export const isHighRisk = (cap: Entity | undefined) => (cap?.properties as { risk?: string } | undefined)?.risk === "high";

/** A role's capabilities: its own and those it inherits from the roles it imports. */
export function roleCapabilities(role: Entity): { own: string[]; inherited: string[] } {
  const own = props(role).capabilities ?? [];
  return { own, inherited: (props(role).importedCapabilities ?? []).filter((c) => !own.includes(c)) };
}

/** The roles a user holds (directly; inherited roles' capabilities are in importedCapabilities). */
export function userRoles(catalog: Catalog, user: Entity): Entity[] {
  return catalog.edgesFrom(user.id).filter((x) => x.type === "memberOf").map((x) => catalog.byId.get(x.to))
    .filter((r): r is Entity => r?.type === "role");
}

/** A user's capabilities, through all their roles. */
export function userCapabilities(catalog: Catalog, user: Entity): Map<string, string[]> {
  const out = new Map<string, string[]>(); // capability -> roles giving it
  for (const r of userRoles(catalog, user)) {
    const { own, inherited } = roleCapabilities(r);
    for (const c of [...own, ...inherited]) push(out, c, r.name);
  }
  return out;
}

/** Add to a list in a map (lists grow in place: copying them is quadratic on large estates). */
function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

export interface Holders {
  direct: Entity[]; // roles granting it themselves
  inherited: Entity[]; // roles that get it from a role they import
  users: Entity[];
}

const cache = new WeakMap<Catalog, Map<string, Holders>>();

/** Who holds each capability on its stack: roles granting it, roles inheriting it, users. */
export function holders(catalog: Catalog, cap: Entity): Holders {
  let all = cache.get(catalog);
  if (!all) {
    all = new Map();
    const roles = catalog.ofType("role");
    const members = new Map<string, Entity[]>(); // role id -> users
    for (const u of catalog.ofType("user")) {
      for (const r of userRoles(catalog, u)) push(members, r.id, u);
    }
    const seen = new Map<string, Set<Entity>>(); // capability -> its users so far, each once
    for (const r of roles) {
      const { own, inherited } = roleCapabilities(r);
      for (const [list, key] of [[own, "direct"], [inherited, "inherited"]] as const) {
        for (const c of list) {
          const id = `${r.instance}\u0000${c}`;
          let h = all.get(id);
          let users = seen.get(id);
          if (!h || !users) {
            all.set(id, (h = { direct: [], inherited: [], users: [] }));
            seen.set(id, (users = new Set()));
          }
          h[key].push(r);
          for (const u of members.get(r.id) ?? []) {
            if (!users.has(u)) {
              users.add(u);
              h.users.push(u);
            }
          }
        }
      }
    }
    cache.set(catalog, all);
  }
  return all.get(`${cap.instance}\u0000${cap.name}`) ?? { direct: [], inherited: [], users: [] };
}
