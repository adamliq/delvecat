import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { topology } from "./deploymentTopology";
import { appMatrix, buildFlow, cellState, hostPath, OTHER } from "./deploymentViews";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "deploymentServer", properties } as unknown as Entity;
};

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "top", name: "Top", kind: "splunkEnterprise", properties: { deploymentTier: 1 } },
    { id: "emea", name: "EMEA", kind: "splunkEnterprise", properties: { deploymentTier: 2, deploymentClient: { upstreamInstance: "top" } } },
  ],
  entities: [
    ent("top:serverClass:linux"),
    ent("top:deploymentApp:uf_base", { version: "1.4" }),
    ent("top:deploymentApp:retired", { version: "0.1" }),
    ent("top:deploymentClient:web01", { appFailures: { uf_base: { reason: "disk full" } } }),
    ent("top:deploymentClient:web02"),
    ent("top:input:uf_base:monitor:///var/log/messages", { index: "os" }),
    ent("top:input:uf_base:monitor:///var/log/secure", { index: "sec" }),
    ent("top:outputGroup:uf_base:tcpout:idx", { servers: ["idx1:9997"] }),
    ent("emea:serverClass:fw"),
    ent("emea:deploymentApp:uf_base", { version: "1.3" }),
    ent("emea:deploymentClient:fw01"),
  ],
  edges: [
    { from: "top:serverClass:linux", to: "top:deploymentApp:uf_base", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:deploymentClient:web01", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:deploymentClient:web02", type: "deploys" },
    { from: "top:deploymentClient:web01", to: "top:serverClass:linux", type: "memberOf" },
    { from: "top:deploymentClient:web02", to: "top:serverClass:linux", type: "memberOf" },
    { from: "top:deploymentApp:uf_base", to: "top:input:uf_base:monitor:///var/log/messages", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:input:uf_base:monitor:///var/log/secure", type: "deploys" },
    { from: "top:deploymentApp:uf_base", to: "top:outputGroup:uf_base:tcpout:idx", type: "deploys" },
    { from: "emea:serverClass:fw", to: "emea:deploymentApp:uf_base", type: "deploys" },
    { from: "emea:deploymentApp:uf_base", to: "emea:deploymentClient:fw01", type: "deploys" },
    { from: "emea:deploymentClient:fw01", to: "emea:serverClass:fw", type: "memberOf" },
  ],
} as unknown as CatalogBundle;

const catalog = new Catalog(bundle);
const servers = topology(catalog);

describe("apps by server", () => {
  it("compares each server's version with the top tier's, with failures and unused apps", () => {
    const rows = appMatrix(servers);
    expect(rows.map((r) => r.name)).toEqual(["retired", "uf_base"]);
    const [retired, base] = rows;
    expect(base.reference).toBe("1.4");
    const top = base.cells.get("top")!, emea = base.cells.get("emea")!;
    expect([top.clients, top.failed, cellState(top, base.reference)]).toEqual([2, 1, "failed"]);
    expect([emea.version, cellState(emea, base.reference)]).toEqual(["1.3", "drift"]);
    expect(cellState(retired.cells.get("top")!, retired.reference)).toBe("unused");
    expect(retired.cells.has("emea")).toBe(false);
    expect(rows.every((r) => r.differs)).toBe(true);
  });
});

describe("flows", () => {
  it("runs server, class, app, index with hosts split between an app's indexes", () => {
    const flow = buildFlow([servers[0]]);
    expect(flow.columns).toEqual(["Deployment server", "Server class", "App", "Index"]);
    const v = (from: string, to: string) => flow.links.find((l) => l.from === from && l.to === to)?.value;
    expect(v("0:Top", "1:linux")).toBe(2);
    expect(v("1:linux", "2:uf_base")).toBe(2);
    expect([v("2:uf_base", "3:os"), v("2:uf_base", "3:sec")]).toEqual([1, 1]);
  });

  it("leaves classes out for every server at once, and groups the smallest as Other", () => {
    const flow = buildFlow(servers, false);
    expect(flow.columns).toEqual(["Deployment server", "App", "Index"]);
    expect(flow.nodes.filter((n) => n.col === 0).map((n) => [n.label, n.value])).toEqual([["Top", 2], ["EMEA", 1]]);
    // EMEA's copy of uf_base has no inputs read: it ends at the app.
    expect(flow.links.some((l) => l.from === "1:uf_base" && l.to === "2:os")).toBe(true);

    const many = { ...servers[0], classes: Array.from({ length: 30 }, (_, i) => ({ ...servers[0].classes[0], cls: { ...servers[0].classes[0].cls, name: `c${i}` } })) };
    const grouped = buildFlow([many]);
    const classes = grouped.nodes.filter((n) => n.col === 1);
    expect(classes.length).toBe(15); // 14 kept and Other
    expect(classes.at(-1)!.label).toBe(OTHER);
  });
});

describe("one host's path", () => {
  it("names its server, classes, apps, inputs and outputs", () => {
    const p = hostPath(catalog, servers, catalog.byId.get("top:deploymentClient:web01")!);
    expect(p.server).toBe("Top");
    expect(p.classes.map((x) => x.name)).toEqual(["linux"]);
    expect(p.apps.map((x) => x.name)).toEqual(["uf_base"]);
    expect(p.inputs.map((x) => x.properties?.index)).toEqual(["os", "sec"]);
    expect(p.outputs.map((x) => x.id)).toEqual(["top:outputGroup:uf_base:tcpout:idx"]);
  });
});
