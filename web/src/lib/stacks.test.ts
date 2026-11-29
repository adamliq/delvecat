import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { scopedBundle } from "./CatalogContext";
import { Catalog } from "./catalog";
import { buildChanges } from "./changes";
import { filterFindings } from "./findings";
import { filterItems, focusFilters, hasPrevious, items, resolvedOn } from "./healthView";
import { coverageBy } from "./insights";
import { catalogTables } from "./sql";
import { stackOf, stackOfId, wholeCatalog } from "./stacks";
import { importAgeDays } from "./transfer";

const e = (id: string, instance: string, extra: Partial<Entity> = {}): Entity =>
  ({ id, type: "savedSearch", name: id, instance, product: "splunk", app: "acme",
    health: { status: "warning", checks: [{ check: "skipped", status: "warning", message: "m" }] }, ...extra }) as Entity;

const bundle = {
  schemaVersion: "0.1.0", generatedAt: "2026-11-24T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "adhoc", name: "Ad hoc", kind: "splunkCloud" },
    { id: "es", name: "ES", kind: "splunkCloud", webUrl: "https://es.example.com", imported: { from: "stack es:8089", at: "2026-11-20T00:00:00Z", by: "alice" } },
  ],
  entities: [e("a1", "adhoc"), e("a2", "adhoc"), e("s1", "es")],
  edges: [],
} as unknown as CatalogBundle;

describe("several stacks in one catalog", () => {
  it("filters findings by stack", () => {
    const all = items(bundle.entities, bundle, new Map());
    expect(filterItems(all, { instance: "es" }).map((x) => x.entity.id)).toEqual(["s1"]);
    expect(filterFindings(all, { instance: "adhoc" })).toHaveLength(2);
  });

  it("groups documentation coverage by stack", () => {
    const { groups } = coverageBy(new Catalog(bundle), "instance", true);
    expect(groups.map((g) => [g.group, g.total]).sort()).toEqual([["adhoc", 2], ["es", 1]]);
  });

  it("lists each stack's address and import in SQL", async () => {
    const tables = catalogTables(bundle);
    const inst = tables.find((t) => t.name === "instances")!;
    const cols = inst.columns.map((c) => c.name);
    const es = inst.rows.find((r) => r[0] === "es")!;
    expect(es[cols.indexOf("web_url")]).toBe("https://es.example.com");
    expect(es[cols.indexOf("imported_from")]).toBe("stack es:8089");
    expect(es[cols.indexOf("imported_by")]).toBe("alice");
    expect(inst.rows.find((r) => r[0] === "adhoc")![cols.indexOf("imported_from")]).toBeNull();
  });

  it("ages imports in days", () => {
    expect(importAgeDays("2026-11-20T00:00:00Z", Date.parse("2026-11-24T12:00:00Z"))).toBe(4);
    expect(importAgeDays(undefined)).toBeUndefined();
  });
});

describe("history with one stack chosen", () => {
  const obj = (id: string, extra: Partial<Entity> = {}) =>
    ({ id, type: id.split(":")[1], name: id.split(":")[2], instance: id.split(":")[0], product: "splunk", ...extra }) as Entity;
  const removed = (id: string) => ({ id, type: id.split(":")[1] as Entity["type"], name: id.split(":")[2] });
  const fixed = (id: string, how: "fixed" | "removed") => ({ id, type: id.split(":")[1], name: id.split(":")[2], check: "silent", status: "warning" as const, message: "m", how });
  const whole = {
    schemaVersion: "0.1.2", generatedAt: "2026-11-28T10:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "acme", name: "Acme", kind: "splunkEnterprise" }, { id: "acme-ds", name: "Acme DS", kind: "deploymentServer" }],
    entities: [
      obj("acme:index:web"), obj("acme:savedSearch:busy"), obj("acme:macro:m"),
      obj("acme-ds:serverClass:all"), obj("acme-ds:deploymentApp:fw"),
    ],
    edges: [],
    changes: {
      previousGeneratedAt: "2026-11-27T10:00:00Z",
      // two of the five were added on the deployment server; one acme object added then is gone since
      added: ["acme:index:web", "acme-ds:serverClass:all", "acme:savedSearch:busy", "acme-ds:deploymentApp:fw", "acme:macro:gone"],
      modified: ["acme:macro:m", "acme-ds:serverClass:all"],
      removed: [removed("acme:savedSearch:old"), removed("acme-ds:deploymentClient:dc1"), removed("acme-ds:deploymentClient:dc2")],
      details: { "acme:macro:m": [{ key: "definition", before: "a", after: "b" }], "acme-ds:serverClass:all": [{ key: "whitelist", before: "x", after: "y" }] },
    },
    changeHistory: [{
      previousGeneratedAt: "2026-11-26T10:00:00Z", generatedAt: "2026-11-27T10:00:00Z",
      added: ["acme-ds:serverClass:all"], modified: ["acme:index:web"], removed: [removed("acme-ds:deploymentClient:dc0")],
    }],
    resolvedFindings: [fixed("acme-ds:deploymentClient:dc1", "removed"), fixed("acme-ds:serverClass:all", "fixed"), fixed("acme-ds:deploymentClient:dc2", "removed")],
    healthHistory: [{ at: "2026-11-27T10:00:00Z", critical: 1, warning: 9 }, { at: "2026-11-28T10:00:00Z", critical: 0, warning: 7 }],
    ingestionReport: [
      { connector: "health", status: "ok", message: "as of 2026-11-28T09:00:00Z", instance: "acme" },
      { connector: "splunk.apps", status: "ok", instance: "acme-ds" },
      { connector: "governance", status: "ok" },
    ],
  } as unknown as CatalogBundle;

  it("works out an object's stack from the object, or from its id when it is gone", () => {
    const c = new Catalog(whole);
    expect(stackOf(c, "acme-ds:serverClass:all")).toBe("acme-ds");
    expect(stackOf(c, "acme-ds:deploymentClient:dc1")).toBe("acme-ds"); // removed: from the id
    expect(stackOf(c, "acme:savedSearch:old")).toBe("acme");
    expect(stackOf(c, "other:index:x")).toBeUndefined();
    // the longest stack id that the id starts with
    expect(stackOfId("a:b:index:x", ["a", "a:b"])).toBe("a:b");
    expect(stackOfId("a:index:x", ["a", "a:b"])).toBe("a");
  });

  it("limits changes, earlier builds' changes, fixed findings and build reports to the stack", () => {
    const s = scopedBundle(whole, "acme");
    expect(s.changes!.added).toEqual(["acme:index:web", "acme:savedSearch:busy", "acme:macro:gone"]);
    expect(s.changes!.modified).toEqual(["acme:macro:m"]);
    expect(s.changes!.removed.map((r) => r.id)).toEqual(["acme:savedSearch:old"]);
    expect(Object.keys(s.changes!.details!)).toEqual(["acme:macro:m"]);
    expect(s.changes!.previousGeneratedAt).toBe("2026-11-27T10:00:00Z");
    expect(s.changeHistory![0]).toMatchObject({ generatedAt: "2026-11-27T10:00:00Z", added: [], modified: ["acme:index:web"], removed: [] });
    expect(s.resolvedFindings).toEqual([]);
    expect(s.ingestionReport!.map((r) => r.connector)).toEqual(["health", "governance"]);

    const ds = scopedBundle(whole, "acme-ds");
    expect(ds.changes!.added).toEqual(["acme-ds:serverClass:all", "acme-ds:deploymentApp:fw"]);
    expect(ds.changes!.removed.map((r) => r.id)).toEqual(["acme-ds:deploymentClient:dc1", "acme-ds:deploymentClient:dc2"]);
    expect(ds.resolvedFindings!.map((r) => r.id)).toEqual(["acme-ds:deploymentClient:dc1", "acme-ds:serverClass:all", "acme-ds:deploymentClient:dc2"]);
    expect(ds.ingestionReport!.map((r) => r.connector)).toEqual(["splunk.apps", "governance"]);
    // the Changes page's builds count the stack's changes only
    expect(buildChanges(new Catalog(ds)).map((b) => [b.added.length, b.modified.length, b.removed.length])).toEqual([[2, 1, 2], [1, 0, 1]]);

    // the whole catalog is left as it was
    expect(whole.changes!.added).toHaveLength(5);
    expect(whole.resolvedFindings).toHaveLength(3);
  });

  it("keeps the whole catalog's health trend apart: it is not one stack's", () => {
    const s = scopedBundle(whole, "acme");
    expect(s.healthHistory).toBeUndefined();
    expect(wholeCatalog(s)).toBe(whole);
    expect(wholeCatalog(whole)).toBe(whole);
    expect(hasPrevious(s)).toBe(true); // new findings still tell from old
  });

  it("lists findings fixed on the stack chosen on the Health page", () => {
    const c = new Catalog(whole);
    expect(resolvedOn(c, "acme")).toEqual([]);
    expect(resolvedOn(c, "acme-ds")).toHaveLength(3);
    expect(resolvedOn(c, "")).toHaveLength(3);
  });

  it("keeps the stack when a Health tile picks findings", () => {
    const current = { instance: "acme", status: "warning" as const, owner: "bob", text: "x" };
    expect(focusFilters(current, { status: "critical" })).toEqual({ instance: "acme", status: "critical" });
    expect(focusFilters({}, { onlyNew: true })).toEqual({ instance: undefined, onlyNew: true });
  });
});
