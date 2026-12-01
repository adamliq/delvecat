import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { machineGroups, machineKey, sameMachine } from "./sameMachine";

const ent = (id: string): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties: {} } as unknown as Entity;
};
const c = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "sh", name: "Search head", kind: "splunkEnterprise", properties: { serverName: "SPLK-SH01.corp.example" } }, { id: "ds", name: "Deployment server", kind: "splunkEnterprise" }],
  entities: [
    ent("sh:host:web01.corp.example"), ent("sh:forwarder:WEB01"), ent("ds:deploymentClient:web01"),
    ent("stream:streamForwarder:web01.corp.example"), ent("stream:streamForwarder:10.0.0.9"),
    ent("sh:host:splk-sh01"), ent("sh:host:10.0.0.5"), ent("sh:forwarder:10.0.0.5"), ent("sh:host:localhost"),
    ent("sh:soarApp:web01"), ent("sh:host:db01"),
    ent("sh:host:srv.site1.example"), ent("sh:host:srv.site2.example"), ent("sh:forwarder:srv"), ent("sh:forwarder:SRV.site2.example"),
  ],
  edges: [],
} as unknown as CatalogBundle);

describe("same machine", () => {
  it("matches names regardless of case, full or short; not addresses or loopback", () => {
    expect(machineKey("WEB01.corp.example")).toBe("web01");
    expect(machineKey("10.0.0.5")).toBeUndefined();
    expect(machineKey("localhost")).toBeUndefined();
    expect(machineKey("fe80::1")).toBeUndefined();
  });

  it("links a host to its forwarder and deployment client, across stacks", () => {
    const s = sameMachine(c, c.byId.get("sh:host:web01.corp.example")!);
    expect(s.objects.map((o) => o.id).sort()).toEqual(["ds:deploymentClient:web01", "sh:forwarder:WEB01", "stream:streamForwarder:web01.corp.example"]);
    // An app named like a host is not a machine.
    expect(s.objects.some((o) => o.type === "soarApp")).toBe(false);
  });

  it("names the Splunk server whose own name it is, and leaves the rest alone", () => {
    expect(sameMachine(c, c.byId.get("sh:host:splk-sh01")!).servers.map((i) => i.id)).toEqual(["sh"]);
    expect(sameMachine(c, c.byId.get("sh:host:10.0.0.5")!).objects).toEqual([]);
    expect(sameMachine(c, c.byId.get("sh:host:db01")!)).toEqual({ objects: [], servers: [] });
    expect(machineGroups(c).map((g) => g.length).sort()).toEqual([2, 4]);
  });

  it("a Stream forwarder is one of the machine's roles, not one named by its address", () => {
    const sf = sameMachine(c, c.byId.get("stream:streamForwarder:web01.corp.example")!);
    expect(sf.objects.map((o) => o.type).sort()).toEqual(["deploymentClient", "forwarder", "host"]);
    expect(sameMachine(c, c.byId.get("stream:streamForwarder:10.0.0.9")!).objects).toEqual([]);
  });

  it("machines in different domains are different; a short name several could have is linked to none", () => {
    expect(sameMachine(c, c.byId.get("sh:host:srv.site2.example")!).objects.map((o) => o.id)).toEqual(["sh:forwarder:SRV.site2.example"]);
    expect(sameMachine(c, c.byId.get("sh:host:srv.site1.example")!).objects).toEqual([]);
    expect(sameMachine(c, c.byId.get("sh:forwarder:srv")!)).toEqual({ objects: [], servers: [], ambiguous: { short: "srv", names: 2 } });
  });
});
