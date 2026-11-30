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

describe("a deployment server cluster", () => {
  const node = (n: string) => [
    ent(`${n}:serverClass:linux`),
    ent(`${n}:deploymentApp:base`, { version: "2.0" }),
    ent(`${n}:deploymentClient:${n}-uf1`),
    ent(`${n}:deploymentClient:${n}-uf2`),
  ];
  const links = (n: string) => [
    { from: `${n}:serverClass:linux`, to: `${n}:deploymentApp:base`, type: "deploys" },
    { from: `${n}:deploymentClient:${n}-uf1`, to: `${n}:serverClass:linux`, type: "memberOf" },
    { from: `${n}:deploymentClient:${n}-uf2`, to: `${n}:serverClass:linux`, type: "memberOf" },
    { from: `${n}:deploymentApp:base`, to: `${n}:deploymentClient:${n}-uf1`, type: "deploys" },
  ];
  const cluster = {
    ...bundle,
    instances: [
      { id: "a1", name: "a1", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
      { id: "a2", name: "a2", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
      { id: "a3", name: "a3", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
      { id: "b1", name: "b1", kind: "splunkEnterprise", properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "a2", upstream: "lb:8089" } } },
    ],
    entities: [
      ...node("a1"), ...node("a2"), ...node("a3"),
      // a2 also relays to b1: a class of its own, which does not stop it being a node.
      ent("a2:serverClass:relay_b1"), ent("a2:deploymentClient:b1", { deploymentServerInstance: "b1" }),
      ent("b1:serverClass:region"), ent("b1:deploymentApp:base", { version: "2.0" }),
    ],
    edges: [
      ...links("a1"), ...links("a2"), ...links("a3"),
      { from: "a2:deploymentClient:b1", to: "a2:serverClass:relay_b1", type: "memberOf" },
      { from: "b1:serverClass:region", to: "b1:deploymentApp:base", type: "deploys" },
    ],
  } as unknown as CatalogBundle;

  it("is one server: its nodes, their clients together, classes and apps once", () => {
    const [c, b1] = topology(new Catalog(cluster));
    expect(c.nodes.map((n) => n.id)).toEqual(["a1", "a2", "a3"]);
    expect(c.name).toBe("Cluster of a1, a2, a3");
    expect(c.clients.length).toBe(7); // 2 per node and the downstream server
    const linux = c.classes.find((x) => x.cls.name === "linux")!;
    expect([linux.clients.length, linux.apps.length, linux.apps[0].clients.length]).toEqual([6, 1, 3]);
    expect(c.classes.map((x) => x.cls.name).sort()).toEqual(["linux", "relay_b1"]);
    expect(c.downstream).toEqual([{ id: "b1", name: "b1" }]);
    // The tier-2 server takes apps from the cluster, not from one node.
    expect(b1.nodes.length).toBe(1);
    expect(b1.upstream).toEqual({ name: "Cluster of a1, a2, a3" });
  });
});
