import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { roleCounts, servers, stackRoles, versionCounts } from "./servers";

describe("servers", () => {
  const rows = servers(new Catalog(demoBundle()));
  const by = (name: string) => rows.find((r) => r.name === name)!;

  it("joins one machine's roles into one row", () => {
    const uf = by("uf-linux-01");
    expect(uf.roles).toEqual(["Universal forwarder", "Deployment client", "Sends data"]);
    expect(uf.version).toBe("9.4.17");
    expect(uf.stacks.sort()).toEqual(["acme", "acme-ds", "acme-stg"]);
    expect(uf.serverClasses).toEqual(["all_forwarders", "linux_hosts"]);
    expect(uf.managedBy).toEqual(["acme-ds"]);
    expect(uf.ip).toBe("172.18.0.3");
    // The worst finding of any of its objects, and every finding.
    expect(uf.health).toBe("critical");
    // Listed once, though both stacks' copies of the forwarder report it.
    expect(uf.checks.filter((c) => c.check === "queueBlocked")).toHaveLength(1);
    expect(uf.kbReceived24h).toBe(1448);
  });

  it("puts stacks built on one machine in one row, with their server roles", () => {
    const row = rows.find((r) => r.built.some((i) => i.id === "acme"))!;
    expect(row.built.map((i) => i.id).sort()).toEqual(["acme", "acme-ds"]);
    expect(row.roles).toEqual(expect.arrayContaining(["Indexer", "Deployment server", "Licence manager"]));
    expect(row.objects.some((e) => e.type === "instance")).toBe(true);
  });

  it("lists an Edge Processor or Cloud stack once however many stacks name it", () => {
    expect(rows.filter((r) => r.roles.includes("Edge Processor"))).toHaveLength(1);
    expect(rows.filter((r) => r.roles.includes("Splunk Cloud"))).toHaveLength(1);
    expect(by("acme.api.scs.splunk.com").version).toBe("10.6.2.5");
  });

  it("leaves out hosts that only send data", () => {
    expect(rows.some((r) => r.roles.length === 1 && r.roles[0] === "Sends data")).toBe(false);
  });

  it("counts roles and versions", () => {
    expect(roleCounts(rows).find(([r]) => r === "Universal forwarder")?.[1]).toBe(1);
    expect(versionCounts(rows)[0][0]).toBe("10.6.2.5");
  });
});

describe("stack roles", () => {
  it("names Splunk's server roles", () => {
    expect(stackRoles({ id: "a", name: "a", kind: "splunkEnterprise", roles: ["search_head", "shc_member", "kv_store", "cluster_search_head"] })).toEqual(["Search head", "SHC member"]);
    expect(stackRoles({ id: "c", name: "c", kind: "splunkCloud" })).toEqual(["Splunk Cloud"]);
    expect(stackRoles({ id: "s", name: "s", kind: "soar" })).toEqual(["SOAR"]);
  });

  it("gives a forwarder its kind and keeps versions that disagree", () => {
    const b = {
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }],
      entities: [
        { id: "a:forwarder:hf1", type: "forwarder", name: "hf1", product: "splunk", instance: "a", properties: { fwdType: "full", version: "9.3.2", observed: { lastSeen: "2026-01-01T00:00:00Z", kbReceived24h: 10 } } },
        { id: "a:deploymentClient:G", type: "deploymentClient", name: "G", product: "deploymentServer", instance: "a", properties: { hostname: "hf1", splunkVersion: "9.4.0", observed: { lastPhoneHome: "2026-01-02T00:00:00Z" } } },
      ],
      edges: [{ from: "a:forwarder:hf1", to: "a:deploymentClient:G", type: "sameMachine", origin: "inferred" }],
    } as unknown as CatalogBundle;
    const hf = servers(new Catalog(b)).find((r) => r.name === "hf1")!;
    expect(hf.roles).toEqual(["Heavy forwarder", "Deployment client"]);
    expect([hf.version, hf.otherVersions]).toEqual(["9.3.2", ["9.4.0"]]);
    expect(hf.lastSeen).toBe("2026-01-02T00:00:00Z");
    expect(hf.kbReceived24h).toBe(10);
  });
});
