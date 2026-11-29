import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

export interface EffectiveClassification {
  name: string;
  via?: string | null;
  derived: boolean;
  how: "annotated" | "field" | "derivedField" | "sourcetype" | "lineage";
  sensitive: boolean;
  /** The columns that hold it; absent when the whole object is classified. */
  columns?: string[];
  /** Field filters that remove, hash or replace every column holding it. */
  maskedBy?: string[];
}

export interface Access {
  roles: string[];
  filteredRoles: string[];
  users: string[];
  everyone: boolean;
  /** Every sensitive column is masked by field filters (except for unmaskedRoles). */
  masked?: boolean;
  unmaskedRoles?: string[];
}

export interface SensitiveAccess {
  id: string;
  classifications: string[];
  how: "search" | "read";
  filtered?: boolean;
  viaRoles?: string[];
}

type Gov = {
  classifications?: EffectiveClassification[];
  access?: Access;
  sensitiveAccess?: SensitiveAccess[];
  readsClassified?: string[];
  stops?: string[];
};
const gov = (e: Entity) => (e.governance ?? {}) as Gov;

export const effectiveClassifications = (e: Entity) => gov(e).classifications ?? [];
export const access = (e: Entity) => gov(e).access;
const userReach = new WeakMap<Catalog, Map<string, SensitiveAccess[]>>();

/**
 * Sensitive data an object can reach. Roles carry it (inherited roles included);
 * a user's is the union of their roles', derived here rather than stored on every
 * user (older bundles that stored it still work). Where several roles reach the same
 * data, the widest access wins: unfiltered when any of them is.
 */
export function sensitiveAccess(e: Entity, catalog?: Catalog): SensitiveAccess[] {
  const own = gov(e).sensitiveAccess;
  // Users and identity groups (SAML/LDAP) reach what their roles reach.
  if (own || (e.type !== "user" && e.type !== "authGroup") || !catalog) return own ?? [];
  let cache = userReach.get(catalog);
  if (!cache) userReach.set(catalog, (cache = new Map()));
  let reach = cache.get(e.id);
  if (!reach) {
    const byStore = new Map<string, SensitiveAccess & { viaRoles: string[] }>();
    const roles = catalog.edgesFrom(e.id).filter((x) => x.type === "memberOf").map((x) => x.to).sort();
    for (const rid of roles) {
      const role = catalog.byId.get(rid);
      for (const a of role ? gov(role).sensitiveAccess ?? [] : []) {
        const item = byStore.get(a.id);
        if (!item) {
          byStore.set(a.id, { ...a, viaRoles: [rid] });
          continue;
        }
        item.viaRoles.push(rid);
        // Filtered only while every role reaching it is filtered (a role's search filter
        // does not limit what another role of the user can search).
        if (item.filtered && !a.filtered) item.filtered = a.filtered ?? false;
        if (a.classifications.some((c) => !item.classifications.includes(c))) {
          item.classifications = [...new Set([...item.classifications, ...a.classifications])].sort();
        }
      }
    }
    reach = [...byStore.values()].sort((a, b) => a.id.localeCompare(b.id));
    cache.set(e.id, reach);
  }
  return reach;
}
export const readsClassified = (e: Entity) => gov(e).readsClassified ?? [];
/** Classifications this object reads but does not pass on (stopsClassifications). */
export const stoppedClassifications = (e: Entity) => gov(e).stops ?? [];
export const isSensitive = (e: Entity) => effectiveClassifications(e).some((c) => c.sensitive);

/** Where classified data can be stored (as the build counts sensitive data stores). */
export const STORE_TYPES = new Set(["index", "sourcetype", "lookup", "kvCollection", "externalTable", "dataModel", "field"]);

/** The governance report's counts for some objects (one stack's): as the build counts them for
 * the whole catalog. */
export function governanceCounts(entities: Entity[]): { sensitiveStores: number; exposedToEveryone: number } {
  let sensitiveStores = 0;
  let exposedToEveryone = 0;
  for (const e of entities) {
    if (STORE_TYPES.has(e.type) && isSensitive(e)) sensitiveStores++;
    const a = access(e);
    if (a?.everyone && !a.masked) exposedToEveryone++;
  }
  return { sensitiveStores, exposedToEveryone };
}

/** "PII.IPAddress" matches a "PII" filter. */
export const matchesClass = (name: string, filter: string) => !filter || name === filter || name.startsWith(`${filter}.`);

export const HOW_LABEL: Record<EffectiveClassification["how"], string> = {
  annotated: "annotated",
  field: "from a field",
  derivedField: "derived from a field",
  sourcetype: "from its sourcetype",
  lineage: "derived through lineage",
};
