import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { EntitySearch } from "./search";
import { deploymentNeighbours } from "./tiers";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "deploymentServer", properties } as unknown as Entity;
};

const bundle = {
  instances: [
    { id: "ds1", name: "DS One", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { deploymentTier: 1 } },
    { id: "ds2", name: "DS Two", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "ds1", upstream: "ds1.corp:8089" } } },
    { id: "ds3", name: "DS Three", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { deploymentClient: { upstream: "far-ds.corp:8089" } } },
    { id: "idx", name: "Indexer", kind: "splunkEnterprise", roles: ["indexer"] },
  ],
  entities: [ent("ds1:deploymentClient:ds2", { deploymentServerInstance: "ds2" }), ent("idx:index:main"), ent("ds1:serverClass:all")],
} as unknown as CatalogBundle;

describe("upstream and downstream deployment servers", () => {
  it("names the server a deployment server takes apps from, and those taking apps from it", () => {
    expect(deploymentNeighbours(bundle, "ds1")).toEqual({ upstream: undefined, downstream: [{ id: "ds2", name: "DS Two" }] });
    expect(deploymentNeighbours(bundle, "ds2")).toEqual({ upstream: { id: "ds1", name: "DS One" }, downstream: [] });
    // Upstream not in the catalog: known by the address it phones home to.
    expect(deploymentNeighbours(bundle, "ds3").upstream).toEqual({ name: "far-ds.corp:8089" });
    expect(deploymentNeighbours(bundle, "idx")).toEqual({ upstream: undefined, downstream: [] });
  });

  it("filters objects by the roles of their server", () => {
    const roles = new Map(bundle.instances.map((i) => [i.id, i.roles ?? []]));
    const s = new EntitySearch(bundle.entities, { serverRole: (e) => roles.get(e.instance) ?? [] });
    const r = s.query("", { serverRole: ["indexer"] });
    expect(r.results.map((e) => e.id)).toEqual(["idx:index:main"]);
    expect(r.facets.serverRole.get("deployment_server")).toBe(2);
  });
});
