import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { shortestPaths } from "./graphPath";
import { objectModel } from "./objectGraph";

const ent = (id: string): Entity => { const [instance, type, name] = id.split(":"); return { id, instance, type, name, product: "splunk", properties: {} } as unknown as Entity; };
const hosts = Array.from({ length: 2000 }, (_, i) => `s:host:h${i}`);
const c = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: ["s:role:analyst", "s:index:web", "s:savedSearch:errors", "s:app:web_app", "s:lookup:alone", ...hosts].map(ent),
  edges: [
    { from: "s:role:analyst", to: "s:index:web", type: "grantsAccess" },
    { from: "s:savedSearch:errors", to: "s:index:web", type: "reads" },
    { from: "s:app:web_app", to: "s:savedSearch:errors", type: "contains" },
    ...hosts.map((h) => ({ from: h, to: "s:index:web", type: "feeds" })),
  ],
} as unknown as CatalogBundle);
const model = objectModel(c);

describe("shortest path", () => {
  it("finds the chain either way along links", () => {
    const p = shortestPaths(model, c, "s:role:analyst", "s:app:web_app", { maxRoutes: 1 });
    expect(p.found && p.routes).toHaveLength(1);
    expect(p.found && p.routes[0].objects.map((o) => o.name)).toEqual(["analyst", "web", "errors", "web_app"]);
    expect(p.found && p.routes[0].links.map((l) => l.kind)).toEqual(["grants access to", "reads", "contains"]);
  });

  it("says when there is none, or when the search would look at too much", () => {
    expect(shortestPaths(model, c, "s:role:analyst", "s:lookup:alone")).toMatchObject({ found: false, reason: "none", maxLinks: 6 });
    expect(shortestPaths(model, c, "s:role:analyst", "s:app:web_app", { maxLinks: 1 })).toMatchObject({ found: false, reason: "none" });
    expect(shortestPaths(model, c, "s:host:h1", "s:lookup:alone", { maxLinks: 6, budget: 500 })).toMatchObject({ found: false, reason: "limit" });
  });
});

describe("every shortest path, and busy objects", () => {
  const two = new Catalog({
    schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
    entities: ["s:savedSearch:a", "s:savedSearch:b", "s:macro:m1", "s:macro:m2", "s:index:main", ...hosts].map(ent),
    edges: [
      { from: "s:savedSearch:a", to: "s:macro:m1", type: "uses" }, { from: "s:savedSearch:b", to: "s:macro:m1", type: "uses" },
      { from: "s:savedSearch:a", to: "s:macro:m2", type: "uses" }, { from: "s:savedSearch:b", to: "s:macro:m2", type: "uses" },
      { from: "s:savedSearch:a", to: "s:index:main", type: "reads" }, { from: "s:savedSearch:b", to: "s:index:main", type: "reads" },
      ...hosts.map((h) => ({ from: h, to: "s:index:main", type: "feeds" })),
    ],
  } as unknown as CatalogBundle);
  const m2 = objectModel(two);

  it("keeps every route of the shortest length, and leaves busy objects out unless asked", () => {
    const all = shortestPaths(m2, two, "s:savedSearch:a", "s:savedSearch:b");
    expect(all.found && all.routes.map((r) => r.objects[1].name)).toEqual(["main", "m1", "m2"]);
    const quiet = shortestPaths(m2, two, "s:savedSearch:a", "s:savedSearch:b", { maxDegree: 100 });
    expect(quiet.found && quiet.routes.map((r) => r.objects[1].name)).toEqual(["m1", "m2"]);
    expect(quiet.busy.map((e) => e.name)).toEqual(["main"]);
    const one = shortestPaths(m2, two, "s:savedSearch:a", "s:savedSearch:b", { maxRoutes: 1 });
    expect(one.found && [one.routes.length, one.more]).toEqual([1, true]);
  });
});
