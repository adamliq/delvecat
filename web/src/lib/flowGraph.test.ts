import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { bloom, flowNeighbours, startObject, startable } from "./flowGraph";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties } as unknown as Entity;
};
const hosts = Array.from({ length: 20 }, (_, i) => ent(`s:host:web${i}`));
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [
    ent("s:index:web", { observed: { dailyEvents: { start: "2026-11-01", counts: [500, 500] } } }),
    ent("s:index:os", { observed: { dailyEvents: { start: "2026-11-01", counts: [5, 5] } } }),
    ent("s:sourcetype:access"), ent("s:savedSearch:errors"), ent("s:role:admin"),
    ent("s:forwarder:uf-01", { receivers: [{ host: "hf-a" }] }), ent("s:forwarder:hf-a"),
    ...hosts,
  ],
  edges: [
    { from: "s:sourcetype:access", to: "s:index:web", type: "feeds" },
    { from: "s:savedSearch:errors", to: "s:index:web", type: "reads" },
    { from: "s:role:admin", to: "s:index:web", type: "grantsAccess" },
    ...hosts.map((h) => ({ from: h.id, to: "s:index:web", type: "feeds" })),
  ],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);

describe("data flow graph", () => {
  it("neighbours are data flow links only", () => {
    const n = flowNeighbours(catalog, "s:index:web").map((x) => x.entity.type);
    expect(n).toContain("sourcetype");
    expect(n).toContain("savedSearch");
    expect(n).not.toContain("role"); // access, not data flow
  });

  it("many neighbours of one type come as one bundle", () => {
    const { single, bundles } = bloom(catalog, "s:index:web", 12);
    expect(single.map((s) => s.entity.name).sort()).toEqual(["access", "errors"]);
    expect(bundles.map((b) => [b.type, b.items.length])).toEqual([["host", 20]]);
  });

  it("forwarders link to who they sent to, both ways", () => {
    expect(flowNeighbours(catalog, "s:forwarder:uf-01").map((x) => [x.entity.name, x.link.kind])).toEqual([["hf-a", "sends to"]]);
    expect(flowNeighbours(catalog, "s:forwarder:hf-a").map((x) => x.link.source)).toEqual(["s:forwarder:uf-01"]);
  });

  it("starts at the busiest index, and finds objects to start from", () => {
    expect(startObject(catalog)?.name).toBe("web");
    expect(startable(catalog, "acc").map((e) => e.name)).toEqual(["access"]);
    expect(startable(catalog, "admin")).toEqual([]); // a role is not part of the flow
  });
});
