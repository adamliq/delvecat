import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { cloudStack, describeRoute, forwarding } from "./forwarding";

const fwd = (name: string, properties: Record<string, unknown>): Entity =>
  ({ id: `cloud:forwarder:${name}`, instance: "cloud", type: "forwarder", name, product: "splunk", properties }) as unknown as Entity;

const bundle = (entities: Entity[], edges: unknown[] = [], instances: unknown[] = [{ id: "cloud", name: "acme", kind: "splunkCloud", properties: { serverName: "sh-i-01.acme.splunkcloud.com" } }]) =>
  ({ schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" }, instances, entities, edges }) as unknown as CatalogBundle;

// The user's case: universal forwarders through two heavy forwarders to Splunk Cloud.
const ufs = ["uf-01", "uf-02", "uf-03"].map((n, i) => fwd(n, {
  fwdType: "uf", sourceIp: `10.0.0.${i + 1}`,
  receivers: [{ host: "hf-a", kb24h: 10, ssl: false, ack: true }, { host: "hf-b", kb24h: 10, ssl: false, ack: true }],
}));
const hfA = fwd("hf-a", { fwdType: "full", receivers: [{ host: "idx-i-0a1.acme.splunkcloud.com", kb24h: 500, ssl: true, ack: true }, { host: "idx-i-0b2.acme.splunkcloud.com", kb24h: 400, ssl: true, ack: true }] });
// hf-b's receivers are not seen: it reports sending to the Splunk Cloud output group by IP.
const hfB = fwd("hf-b", { fwdType: "full", destinations: [{ group: "splunkcloud", ip: "52.1.2.3", port: 9997, kb24h: 300 }] });

describe("forwarding tiers", () => {
  it("names Splunk Cloud stacks", () => {
    expect(cloudStack("inputs.acme.splunkcloud.com:9997")).toBe("acme");
    expect(cloudStack("idx-i-0a1.acme.splunkcloud.com")).toBe("acme");
    expect(cloudStack("acme.splunkcloud.com")).toBe("acme");
    expect(cloudStack("idx1.corp:9997")).toBeUndefined();
  });

  it("finds universal forwarders → two heavy forwarders → Splunk Cloud", () => {
    const f = forwarding(new Catalog(bundle([...ufs, hfA, hfB])));
    expect(f.tiers).toBe(1);
    expect(f.intermediates.map((n) => [n.name, n.kind])).toEqual([["hf-a", "heavy"], ["hf-b", "heavy"]]);
    expect(f.routes.length).toBe(1);
    // One Splunk Cloud: the stack named by hf-a's receivers is where hf-b's group goes too.
    expect(describeRoute(f, f.routes[0])).toBe("3 universal forwarders → hf-a, hf-b → Splunk Cloud (acme)");
    const toCloud = f.hops.filter((h) => h.to === "cloud:acme");
    expect(toCloud.map((h) => [h.from, h.seen, h.ssl ?? null])).toEqual([["hf-a", true, true], ["hf-b", true, null]]);
  });

  it("counts two intermediate tiers, and configured hops not seen", () => {
    const hfEdge = fwd("hf-edge", { fwdType: "full", receivers: [{ host: "hf-a" }] });
    const uf = fwd("uf-dmz", { fwdType: "uf", receivers: [{ host: "hf-edge" }] });
    const out = { id: "cloud:outputGroup:hf_outputs:tcpout:primary", instance: "onprem", type: "outputGroup", name: "tcpout:primary", product: "splunk", properties: { group: "primary", servers: ["idx1.corp:9997"], ssl: true, default: true } } as unknown as Entity;
    const f = forwarding(new Catalog(bundle([...ufs, hfA, hfB, hfEdge, uf, out], [], [
      { id: "cloud", name: "acme", kind: "splunkCloud", properties: {} },
      { id: "onprem", name: "hf-a", kind: "splunkEnterprise", properties: { serverName: "hf-a" } },
    ])));
    expect(f.tiers).toBe(2);
    expect(f.tierOf.get("hf-edge")).toBe(1);
    expect(f.tierOf.get("hf-a")).toBe(2);
    expect(f.routes.map((r) => describeRoute(f, r))).toContain("1 universal forwarder → hf-edge → hf-a → Splunk Cloud (acme), idx1.corp");
    // hf-a's outputs.conf names an indexer no metric shows it sending to.
    expect(f.hops.find((h) => h.from === "hf-a" && h.to === "idx1.corp")).toMatchObject({ seen: false, configured: true, ssl: true });
  });

  it("forwarders sending straight to indexers have no intermediate tier", () => {
    const f = forwarding(new Catalog(bundle([fwd("uf-9", { fwdType: "uf", receivers: [{ host: "idx1" }, { host: "idx2" }] })])));
    expect([f.tiers, f.intermediates.length, f.nodes.get("idx1")?.kind]).toEqual([0, 0, "indexer"]);
  });
});
