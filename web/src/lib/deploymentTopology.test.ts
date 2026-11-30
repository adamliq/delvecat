import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { topology } from "./deploymentTopology";

const ent = (id: string, properties: Record<string, unknown> = {}, extra: Partial<Entity> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "deploymentServer", properties, ...extra } as unknown as Entity;
};

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "top", name: "Top", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
    { id: "emea", name: "EMEA", kind: "splunkEnterprise", properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "top" } } },
  ],
  entities: [
    ent("top:serverClass:linux", { whitelist: ["*-linux-*"] }),
    ent("top:serverClass:empty"),
    ent("top:deploymentApp:uf_base", { version: "1.4" }),
    ent("top:deploymentApp:retired"),
    ent("top:deploymentClient:web01", { hostname: "web01", appFailures: { uf_base: { reason: "disk full" } } }),
    ent("top:deploymentClient:web02", { hostname: "web02" }, { health: { status: "warning", checks: [{ check: "phoneHome", status: "warning", message: "silent" }] } } as Partial<Entity>),
    ent("top:input:uf_base:monitor:///var/log/messages", { index: "os" }),
    ent("top:outputGroup:uf_base:tcpout:idx", { servers: ["idx1:9997"] }),
    ent("emea:serverClass:fw"),
    ent("emea:deploymentApp:uf_base", { receivedFrom: "top:deploymentApp:uf_base" }),
  ],
  edges: [
    { from: "top:serverClass:linux", to: "top:deploymentApp:uf_base", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:deploymentClient:web01", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:deploymentClient:web02", type: "deploys" },
    { from: "top:deploymentClient:web01", to: "top:serverClass:linux", type: "memberOf" },
    { from: "top:deploymentClient:web02", to: "top:serverClass:linux", type: "memberOf" },
    { from: "top:deploymentApp:uf_base", to: "top:input:uf_base:monitor:///var/log/messages", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:outputGroup:uf_base:tcpout:idx", type: "deploys" },
    { from: "emea:serverClass:fw", to: "emea:deploymentApp:uf_base", type: "deploys" },
  ],
} as unknown as CatalogBundle;

describe("deployment topology", () => {
  it("lays out each server, top tier first, with classes, apps, clients and outputs", () => {
    const [top, emea] = topology(new Catalog(bundle));
    expect([top.name, top.tier, emea.name, emea.tier]).toEqual(["Top", 1, "EMEA", 2]);
    expect(emea.upstream).toEqual({ id: "top", name: "Top" });
    expect(top.downstream).toEqual([{ id: "emea", name: "EMEA" }]);
    const linux = top.classes[0];
    expect([linux.cls.name, linux.clients.length, linux.silent.map((c) => c.name)]).toEqual(["linux", 2, ["web02"]]);
    const app = linux.apps[0];
    expect([app.app.name, app.clients.length, app.failed.map((c) => c.name), app.inputs.length, app.outputs.length])
      .toEqual(["uf_base", 2, ["web01"], 1, 1]);
    expect(top.classes[1].cls.name).toBe("empty"); // fewest clients last
    expect(top.unserved.map((a) => a.name)).toEqual(["retired"]);
    expect([top.failedInstalls, top.silent.length, top.outputs.length]).toEqual([1, 1, 1]);
    expect(emea.classes[0].apps[0].fromUpstream).toBe(true);
  });

  it("is empty for a catalog without deployment servers", () => {
    expect(topology(new Catalog({ ...bundle, entities: [], edges: [] } as CatalogBundle))).toEqual([]);
  });
});
