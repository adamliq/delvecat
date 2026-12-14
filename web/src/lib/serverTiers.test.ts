import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { servers } from "./servers";
import { deploymentTier, deploymentTierText, forwardingPlace, forwardingTierText, receiveForward, receiveForwardText } from "./serverTiers";

const ent = (instance: string, type: string, name: string, properties: Record<string, unknown>): Entity =>
  ({ id: `${instance}:${type}:${name}`, instance, type, name, product: "splunk", properties }) as unknown as Entity;

const catalog = () => new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [
    { id: "ds1", name: "ds-top", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { serverName: "ds-top", deploymentTier: 1 } },
    { id: "ds2", name: "ds-eu", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { serverName: "ds-eu", deploymentTier: 2, deploymentClient: { upstreamInstance: "ds1", upstream: "ds-top:8089" } } },
    { id: "ds3", name: "ds-lab", kind: "splunkEnterprise", roles: ["deployment_server"], properties: { serverName: "ds-lab" } },
    { id: "mon", name: "mc", kind: "splunkEnterprise", roles: ["search_head"], properties: { serverName: "mc" } },
  ],
  entities: [
    ent("ds1", "deploymentClient", "ds-eu", { deploymentServerInstance: "ds2" }),
    ent("mon", "forwarder", "uf-01", { fwdType: "uf", receivers: [{ host: "hf-a", kb24h: 5 }] }),
    ent("mon", "forwarder", "uf-02", { fwdType: "uf", receivers: [{ host: "hf-a", kb24h: 5 }] }),
    ent("mon", "forwarder", "hf-a", { fwdType: "full", receivers: [{ host: "idx1", kb24h: 9 }] }),
    ent("mon", "splunkServer", "hf-a", { roles: [], indexAndForward: false, indexesLocally: false, tcpoutDefaultGroups: ["idx"] }),
  ],
  edges: [],
} as unknown as CatalogBundle);

const rowOf = (c: Catalog, name: string) => servers(c).find((r) => r.name === name)!;

describe("server tiers", () => {
  it("places deployment servers in a multi-tier deployment", () => {
    const c = catalog();
    const top = deploymentTier(c, rowOf(c, "ds-top"))!;
    expect(deploymentTierText(top)).toBe("1st tier of a multi-tier deployment: passes apps on to ds-eu");
    expect(deploymentTierText(deploymentTier(c, rowOf(c, "ds-eu"))!)).toBe("2nd tier of a multi-tier deployment: takes apps from ds-top");
    expect(deploymentTierText(deploymentTier(c, rowOf(c, "ds-lab"))!)).toBe("Single tier: no deployment server above or below it");
    expect(deploymentTier(c, rowOf(c, "mc"))).toBeUndefined();
  });

  it("places servers in the forwarding chain, and says whether they receive and forward", () => {
    const c = catalog();
    const hf = rowOf(c, "hf-a");
    const place = forwardingPlace(c, hf)!;
    expect(forwardingTierText(place)).toBe("2nd of 3 tiers (intermediate forwarder): receives from uf-01, uf-02; sends to idx1");
    expect(receiveForwardText(receiveForward(c, hf, place))).toBe(
      "Yes: receives and forwards Splunk data; indexAndForward false: sends on without indexing here");
    expect(receiveForwardText({ receives: true, forwards: true, indexAndForward: true, setting: "[indexAndForward] index = true" })).toBe(
      "Yes: receives and forwards Splunk data; indexAndForward true ([indexAndForward] index = true): keeps a copy and indexes it here");
    const uf = rowOf(c, "uf-01");
    const ufPlace = forwardingPlace(c, uf)!;
    expect(forwardingTierText(ufPlace)).toBe("1st of 3 tiers (where data starts): sends to hf-a");
    expect(receiveForwardText(receiveForward(c, uf, ufPlace))).toBe(
      "No: forwards, receives none; indexAndForward not read (outputs.conf of this server is not in the catalog)");
    expect(forwardingPlace(c, rowOf(c, "mc"))).toBeUndefined();
    expect(receiveForwardText(receiveForward(c, rowOf(c, "mc"), undefined))).toBeUndefined();
  });
});

describe("server tiers in the demo catalogue", () => {
  const demo = () => new Catalog(demoBundle());
  const byName = (c: Catalog, re: RegExp) => servers(c).find((r) => re.test(r.name))!;

  it("puts the EU deployment server below acme-ds, which passes apps on to it", () => {
    const c = demo();
    const top = servers(c).find((r) => r.built.some((i) => i.id === "acme-ds"))!;
    expect(deploymentTierText(deploymentTier(c, top)!)).toBe("1st tier of a multi-tier deployment: passes apps on to Acme EU deployment server");
    const eu = servers(c).find((r) => r.built.some((i) => i.id === "acme-ds-eu"))!;
    expect(deploymentTierText(deploymentTier(c, eu)!)).toBe("2nd tier of a multi-tier deployment: takes apps from Acme deployment server");
  });

  it("chains universal forwarders through the heavy forwarders to the indexers", () => {
    const c = demo();
    const hf1 = byName(c, /^hf-acme-01/);
    const p1 = forwardingPlace(c, hf1)!;
    expect(forwardingTierText(p1)).toBe("2nd of 3 tiers (intermediate forwarder): receives from 4 universal forwarders; sends to acme-idx01.acme.example, acme-idx02.acme.example");
    expect(receiveForwardText(receiveForward(c, hf1, p1))).toBe("Yes: receives and forwards Splunk data; indexAndForward false: sends on without indexing here");
    const hf2 = byName(c, /^hf-acme-02/);
    expect(receiveForwardText(receiveForward(c, hf2, forwardingPlace(c, hf2)))).toBe(
      "Yes: receives and forwards Splunk data; indexAndForward true ([indexAndForward] index = true): keeps a copy and indexes it here");
    expect(forwardingTierText(forwardingPlace(c, byName(c, /^uf-linux-01/))!)).toBe("1st of 3 tiers (where data starts): sends to hf-acme-01, hf-acme-02");
    for (const idx of [/^acme-idx01/, /^acme-idx02/]) {
      const r = byName(c, idx);
      expect(forwardingTierText(forwardingPlace(c, r)!)).toBe("3rd of 3 tiers (where data is indexed): receives from hf-acme-01, hf-acme-02");
      expect(receiveForwardText(receiveForward(c, r, forwardingPlace(c, r)))).toBe("No: receives Splunk data and forwards none");
    }
  });
});

describe("forwarding tiers at scale", () => {
  const fwdEnt = (name: string, to: string[]): Entity =>
    ({ id: `big:forwarder:${name}`, instance: "big", type: "forwarder", name, product: "splunk", properties: { fwdType: "full", receivers: to.map((host) => ({ host })) } }) as unknown as Entity;
  const cat = (entities: Entity[]) => new Catalog({
    schemaVersion: "0.2.0", generatedAt: "2026-12-14T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "big", name: "big", kind: "splunkEnterprise" }], entities, edges: [],
  } as unknown as CatalogBundle);

  it("walks a chain thousands of hops long without running out of stack", () => {
    const n = 5000;
    const c = cat(Array.from({ length: n }, (_, i) => fwdEnt(`f${i}`, [`f${i + 1}`])));
    const first = forwardingPlace(c, servers(c).find((r) => r.name === "f0")!)!;
    expect([first.tier, first.of]).toEqual([1, n + 1]);
    const mid = forwardingPlace(c, servers(c).find((r) => r.name === "f2500")!)!;
    expect([mid.tier, mid.of]).toEqual([2501, n + 1]);
  });

  it("cuts a loop where it closes", () => {
    const c = cat([fwdEnt("a", ["b"]), fwdEnt("b", ["a", "idx"])]);
    const a = forwardingPlace(c, servers(c).find((r) => r.name === "a")!)!;
    expect(a.of).toBeGreaterThanOrEqual(2);
  });

  it("tens of thousands of forwarders sending to the same indexers", () => {
    const c = cat(Array.from({ length: 40_000 }, (_, i) => fwdEnt(`uf${i}`, ["idx1", "idx2", "idx3", "idx4"])));
    const t = performance.now();
    const p = forwardingPlace(c, servers(c).find((r) => r.name === "uf7")!)!;
    expect(forwardingTierText(p)).toBe("1st of 2 tiers (where data starts): sends to idx1, idx2, idx3 and 1 more");
    // Was quadratic (each indexer's list of senders copied for every sender): minutes, or a crash.
    expect(performance.now() - t).toBeLessThan(5000);
  });
});
