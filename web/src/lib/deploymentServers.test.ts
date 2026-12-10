import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { runCypher } from "./cypher";
import { withDeploymentServers } from "./deploymentServers";
import { TYPE_GROUPS, typeGroup } from "./labels";
import { edgeStoreOf } from "./edgeStore";

const ent = (id: string): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "deploymentServer" } as unknown as Entity;
};
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-12-10T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "ds", name: "Acme deployment server", kind: "deploymentServer", properties: { deploymentTier: 1 } },
    { id: "sh", name: "Search head", kind: "splunkEnterprise" },
  ],
  entities: [ent("ds:serverClass:web"), ent("ds:deploymentApp:inputs"), ent("ds:deploymentClient:web01"), ent("ds:deploymentClient:web02"), ent("sh:deploymentClient:sh01"), ent("sh:index:main")],
  edges: [{ from: "ds:serverClass:web", to: "ds:deploymentApp:inputs", type: "deploys" }],
} as unknown as CatalogBundle;

describe("deployment servers as objects", () => {
  const b = withDeploymentServers(bundle);
  const catalog = new Catalog(b);

  it("adds one for each stack with server classes or apps, with its tier and counts", () => {
    const servers = b.entities.filter((e) => (e.type as string) === "deploymentServer");
    expect(servers.map((e) => e.id)).toEqual(["deploymentServer:ds"]);
    expect(servers[0]).toMatchObject({ name: "Acme deployment server", instance: "ds", product: "deploymentServer" });
    expect(servers[0].properties).toEqual({ tier: 1, serverClasses: 1, deploymentApps: 1, clients: 2 });
  });

  it("contains its server classes and apps", () => {
    const to = edgeStoreOf(b).toArray().filter((e) => e.from === "deploymentServer:ds").map((e) => [e.type, e.to]);
    expect(to).toEqual([["contains", "ds:serverClass:web"], ["contains", "ds:deploymentApp:inputs"]]);
    expect(catalog.edgesTo("ds:serverClass:web").map((e) => e.from)).toContain("deploymentServer:ds");
  });

  it("is used by its deployment clients", () => {
    expect(catalog.edgesTo("deploymentServer:ds").filter((e) => e.type === "uses").map((e) => e.from).sort())
      .toEqual(["ds:deploymentClient:web01", "ds:deploymentClient:web02"]);
    // A client of a stack with no server classes or apps has no server to link to.
    expect(catalog.edgesFrom("sh:deploymentClient:sh01")).toEqual([]);
  });

  it("is not added twice, and leaves a catalog without one as it is", () => {
    expect(withDeploymentServers(b)).toBe(b);
    const none = { ...bundle, entities: bundle.entities.filter((e) => e.type === "index") } as CatalogBundle;
    expect(withDeploymentServers(none)).toBe(none);
  });

  it("has its own area in Browse, with its classes, apps and clients", () => {
    expect(typeGroup("deploymentServer")).toBe("Deployment Server");
    expect(TYPE_GROUPS.find(([g]) => g === "Deployment Server")?.[1]).toEqual(["deploymentServer", "serverClass", "deploymentApp", "deploymentClient"]);
  });

  it("is one node in Cypher, not two", () => {
    const r = runCypher(catalog, "MATCH (n) WHERE n.name = 'Acme deployment server' RETURN n.name");
    expect(r.rows).toHaveLength(1);
    const has = runCypher(catalog, "MATCH (ds:deploymentServer)-[:has]->(c:serverClass) RETURN ds.name, c.name");
    expect(has.rows).toEqual([["Acme deployment server", "web"]]);
  });
});
