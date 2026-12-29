/**
 * Which roles can search the exchange index. Every catalog sent there can be decoded by
 * anyone who can search the index, whatever the app's own permissions on its collections:
 * the README's advice (let only publishers and admins search it) is checked here.
 *
 * From the roles the last build read (the catalog's role objects of this stack), or read
 * now with the viewer's own Splunk session (GET only: it changes nothing, and shows only
 * what the viewer may see of the roles).
 */
import type { Entity } from "../generated/catalog";
import { indexMatches } from "./accessMatrix";
import { splunkdUrl } from "./splunkSource";

/** Roles meant to search it: Splunk's admins (Enterprise and Cloud) and the app's
 * publishers, who send and import the catalogs. splunk-system-role is the one Splunk's own
 * processes run as (the scheduled import among them), and imports admin. */
export const EXCHANGE_ROLES_EXPECTED = ["admin", "sc_admin", "delvecat_publisher", "splunk-system-role"];

/** A role's index settings, as Splunk's authorization/roles endpoint gives them. */
export interface RoleIndexes {
  name: string;
  allowed: string[];
  importedAllowed: string[];
  disallowed: string[];
  importedDisallowed: string[];
}

export interface IndexReader {
  role: string;
  /** The pattern that grants it, and whether the role's own setting or an imported role's. */
  pattern: string;
  inherited: boolean;
  /** Not one of EXCHANGE_ROLES_EXPECTED: its users can read every catalog sent there. */
  unexpected: boolean;
}

/** The roles that can search ``index``, the unexpected ones first. A disallowed pattern
 * (Splunk 9.3 and later) wins over an allowed one, as Splunk applies them. */
export function indexReaders(roles: RoleIndexes[], index: string): IndexReader[] {
  const out: IndexReader[] = [];
  for (const r of roles) {
    if ([...r.disallowed, ...r.importedDisallowed].some((p) => indexMatches(p, index))) continue;
    const own = r.allowed.find((p) => indexMatches(p, index));
    const up = own === undefined ? r.importedAllowed.find((p) => indexMatches(p, index)) : undefined;
    const pattern = own ?? up;
    if (pattern === undefined) continue;
    out.push({ role: r.name, pattern, inherited: own === undefined, unexpected: !EXCHANGE_ROLES_EXPECTED.includes(r.name) });
  }
  return out.sort((a, b) => Number(b.unexpected) - Number(a.unexpected) || a.role.localeCompare(b.role));
}

const list = (v: unknown): string[] => {
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string" && x.length > 0);
  // The endpoint gives some lists as text, separated by semicolons (or commas in old conf).
  return typeof v === "string" ? v.split(/[;,]/).map((x) => x.trim()).filter(Boolean) : [];
};

/** The role objects the last build read, of the stacks built here (``own``): imported
 * stacks' roles are about their own indexes, not this one. */
export function rolesFromCatalog(roles: Entity[], own: Set<string>): RoleIndexes[] {
  return roles
    .filter((e) => e.type === "role" && own.has(e.instance))
    .map((e) => {
      const p = (e.properties ?? {}) as Record<string, unknown>;
      return {
        name: e.name,
        allowed: list(p.srchIndexesAllowed),
        importedAllowed: list(p.importedSrchIndexesAllowed),
        disallowed: list(p.srchIndexesDisallowed),
        importedDisallowed: list(p.importedSrchIndexesDisallowed),
      };
    });
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** The roles as Splunk has them now, read with the viewer's session (null: not allowed to
 * list them). Only names and index settings are kept. */
export async function readRolesNow(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<RoleIndexes[] | null> {
  const resp = await fetchFn(splunkdUrl("/services/authorization/roles?output_mode=json&count=0"), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 401 || resp.status === 403) return null;
  if (!resp.ok) throw new Error(`Could not read the roles (HTTP ${resp.status})`);
  const body = (await resp.json()) as { entry?: { name?: unknown; content?: Record<string, unknown> }[] };
  return (body.entry ?? [])
    .filter((e) => typeof e.name === "string")
    .map((e) => {
      const c = e.content ?? {};
      return {
        name: e.name as string,
        allowed: list(c.srchIndexesAllowed),
        importedAllowed: list(c.imported_srchIndexesAllowed),
        disallowed: list(c.srchIndexesDisallowed),
        importedDisallowed: list(c.imported_srchIndexesDisallowed),
      };
    });
}
