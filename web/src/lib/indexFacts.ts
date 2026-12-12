import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

/** Does a role's index pattern (srchIndexesDefault) take in this index? As Splunk matches it:
 * `*` is any run of characters, and a bare wildcard leaves out internal (`_`) indexes. */
export function indexMatches(pattern: string, index: string): boolean {
  if (index.startsWith("_") && !pattern.startsWith("_")) return false;
  const re = new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i");
  return re.test(index);
}

/** Roles on the index's stack that search it by default: a search naming no index reads it
 * when run by someone holding one of them. */
export function defaultSearchRoles(catalog: Catalog, index: Entity): Entity[] {
  if (index.type !== "index") return [];
  return catalog.ofType("role").filter((r) => r.instance === index.instance && (() => {
    const d = (r.properties as Record<string, unknown> | undefined)?.srchIndexesDefault;
    return Array.isArray(d) && d.some((p) => typeof p === "string" && indexMatches(p, index.name));
  })());
}

/** Searches on the index's stack that name no index, so read each runner's default indexes. */
export function noIndexSearches(catalog: Catalog, index: Entity): Entity[] {
  return catalog.bundle.entities.filter((e) => e.instance === index.instance && e.lineage?.implicitIndex);
}
