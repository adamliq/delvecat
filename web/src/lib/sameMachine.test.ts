import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { sameMachine } from "./sameMachine";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties } as unknown as Entity;
};
// As the build writes it (ingestion machines.py).
const c = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "sh", name: "Search head", kind: "splunkEnterprise" }, { id: "ds", name: "Deployment server", kind: "splunkEnterprise" }],
  entities: [
    ent("sh:host:web01.corp.example"), ent("sh:forwarder:WEB01"), ent("ds:deploymentClient:guid-1", { hostname: "web01" }),
    ent("sh:host:splk-sh01", { splunkServerOf: ["sh", "gone"] }), ent("sh:forwarder:srv", { ambiguousMachineName: 2 }), ent("sh:host:db01"),
    ent("sh:host:big", { machineGroupTooLarge: 13 }),
  ],
  edges: [
    { from: "sh:forwarder:WEB01", to: "sh:host:web01.corp.example", type: "feeds" },
    { from: "sh:forwarder:WEB01", to: "sh:host:web01.corp.example", type: "sameMachine" },
    { from: "sh:forwarder:WEB01", to: "ds:deploymentClient:guid-1", type: "sameMachine" },
    { from: "ds:deploymentClient:guid-1", to: "sh:host:web01.corp.example", type: "sameMachine" },
  ],
} as unknown as CatalogBundle);

describe("same machine", () => {
  it("reads the build's links both ways", () => {
    expect(sameMachine(c, c.byId.get("sh:host:web01.corp.example")!).objects.map((o) => o.id).sort()).toEqual(["ds:deploymentClient:guid-1", "sh:forwarder:WEB01"]);
    expect(sameMachine(c, c.byId.get("ds:deploymentClient:guid-1")!).objects.map((o) => o.id).sort()).toEqual(["sh:forwarder:WEB01", "sh:host:web01.corp.example"]);
  });

  it("names the Splunk servers it is, says when a name is ambiguous, and leaves the rest alone", () => {
    expect(sameMachine(c, c.byId.get("sh:host:splk-sh01")!).servers.map((i) => i.id)).toEqual(["sh"]);
    expect(sameMachine(c, c.byId.get("sh:forwarder:srv")!)).toEqual({ objects: [], servers: [], ambiguous: { short: "srv", names: 2 } });
    expect(sameMachine(c, c.byId.get("sh:host:db01")!)).toEqual({ objects: [], servers: [] });
  });

  it("says when too many objects share a name to be one machine (R-34)", () => {
    expect(sameMachine(c, c.byId.get("sh:host:big")!)).toEqual({ objects: [], servers: [], tooMany: 13 });
  });
});
