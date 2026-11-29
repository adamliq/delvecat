/** A catalog of three stacks with the same knowledge objects, some the same, some not. */
import type { CatalogBundle, Entity } from "../generated/catalog";

export const fp = (all: string, groups?: Record<string, string>) => ({ v: 1, all, ...(groups ? { groups } : {}) });
const ko = (instance: string, rest: string, type: Entity["type"], extra: Partial<Entity> = {}): Entity =>
  ({ id: `${instance}:${type}:${rest}`, type, name: rest.split("/").pop(), instance, product: "splunk", app: rest.split("/")[0], ...extra }) as Entity;

const search = { search: "s", alert: "a", display: "d" };
export const stacksBundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-29T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "prod", name: "Prod", kind: "splunkEnterprise" },
    { id: "soar", name: "SOAR", kind: "soar" }, // no knowledge objects: not a stack compared
    { id: "dr", name: "DR", kind: "splunkEnterprise", imported: { from: "index", at: "2026-11-28T00:00:00Z", by: "alice" } },
    { id: "dev", name: "Dev", kind: "splunkEnterprise", imported: { from: "file", at: "2026-11-28T00:00:00Z", by: "alice" } },
  ],
  entities: [
    ko("prod", "search/m1", "macro", { fingerprint: fp("x") }),
    ko("dr", "search/m1", "macro", { fingerprint: fp("x") }),
    ko("dev", "search/m1", "macro", { fingerprint: fp("y") }),
    ko("prod", "search/Errors", "savedSearch", { fingerprint: fp("s1", search), permissions: { read: ["*"] } }),
    ko("dr", "search/Errors", "savedSearch", { fingerprint: fp("s2", { ...search, alert: "a2", display: "d2" }), disabled: true, permissions: { read: ["admin"] } }),
    ko("prod", "search/Overview", "dashboard", { fingerprint: fp("d") }),
    ko("dr", "search/web", "eventtype", { fingerprint: fp("e") }),
    ko("prod", "search/t1", "transform", { fingerprint: fp("t") }),
    ko("dr", "search/t1", "transform"), // built before fingerprints
    { id: "prod:index:main", type: "index", name: "main", instance: "prod", product: "splunk" } as Entity,
    { id: "dr:index:main", type: "index", name: "main", instance: "dr", product: "splunk" } as Entity,
  ],
  edges: [],
} as unknown as CatalogBundle;
