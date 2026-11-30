import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { deploymentModel, inDeployment } from "./deploymentGraph";
import { bloomWith } from "./graphModel";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties } as unknown as Entity;
};
const clients = Array.from({ length: 3 }, (_, i) => ent(`a:deploymentClient:web${i}`));
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "a", name: "ds-a", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
    { id: "b", name: "ds-b", kind: "splunkEnterprise", properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "a" } } },
  ],
  entities: [
    ent("a:serverClass:web"), ent("a:deploymentApp:inputs"), ent("a:deploymentApp:loose"),
    ent("b:serverClass:emea"), ent("a:input:monitor"), ent("a:role:admin"),
    ...clients,
  ],
  edges: [
    { from: "a:serverClass:web", to: "a:deploymentApp:inputs", type: "deploys" },
    ...clients.map((c) => ({ from: c.id, to: "a:serverClass:web", type: "memberOf" })),
    { from: "a:deploymentApp:inputs", to: clients[0].id, type: "deploys" },
    { from: "a:deploymentApp:inputs", to: clients[1].id, type: "deploys" },
  ],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);
const model = deploymentModel(catalog);

describe("deployment graph", () => {
  it("starts at the top tier's server", () => {
    const s = model.startObject(catalog)!;
    expect(s.id).toBe("deploymentServer:a");
    expect(model.typeName?.(s)).toBe("Deployment server, tier 1");
    expect(model.weightText(s)).toBe("3 clients");
  });

  it("a server has its classes, the apps no class deploys and the next tier", () => {
    const n = model.neighbours(catalog, "deploymentServer:a").map((x) => [x.entity.id, x.link.kind]);
    expect(n).toEqual([
      ["a:serverClass:web", "has"],
      ["a:deploymentApp:loose", "holds"],
      ["deploymentServer:b", "passes apps to"],
    ]);
    expect(model.neighbours(catalog, "deploymentServer:b").map((x) => x.link.source)).toContain("deploymentServer:a");
  });

  it("a class links to its server, apps and member clients", () => {
    const n = model.neighbours(catalog, "a:serverClass:web").map((x) => x.entity.type).sort();
    expect(n).toEqual(["deploymentApp", "deploymentClient", "deploymentClient", "deploymentClient", "deploymentServer"]);
    const { bundles } = bloomWith(model, catalog, "a:serverClass:web", 2);
    expect(bundles.map((b) => [b.type, b.items.length])).toEqual([["deploymentClient", 3]]);
  });

  it("an app is sized by its clients; search finds servers and objects", () => {
    expect(model.weightOf(catalog.byId.get("a:deploymentApp:inputs")!)).toBe(2);
    expect(model.startable(catalog, "ds-").map((e) => e.id)).toEqual(["deploymentServer:a", "deploymentServer:b"]);
    expect(model.startable(catalog, "admin")).toEqual([]);
    expect(inDeployment(catalog.byId.get("a:serverClass:web")!)).toBe(true);
  });
});
