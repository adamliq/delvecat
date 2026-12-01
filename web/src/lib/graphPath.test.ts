import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { shortestPath } from "./graphPath";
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
    const p = shortestPath(model, c, "s:role:analyst", "s:app:web_app");
    expect(p.found && p.objects.map((o) => o.name)).toEqual(["analyst", "web", "errors", "web_app"]);
    expect(p.found && p.links.map((l) => l.kind)).toEqual(["grants access to", "reads", "contains"]);
  });

  it("says when there is none, or when the search would look at too much", () => {
    expect(shortestPath(model, c, "s:role:analyst", "s:lookup:alone")).toEqual({ found: false, reason: "none", maxLinks: 6 });
    expect(shortestPath(model, c, "s:role:analyst", "s:app:web_app", 1)).toMatchObject({ found: false, reason: "none" });
    expect(shortestPath(model, c, "s:host:h1", "s:lookup:alone", 6, 500)).toMatchObject({ found: false, reason: "limit" });
  });
});
