import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundleWithEdge } from "./demoCatalog.testutil";
import { indexAndForwardOf, roleCounts, servers, stackRoles, versionCounts } from "./servers";

describe("servers", () => {
  const rows = servers(new Catalog(demoBundleWithEdge()));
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
    expect(row.roles).toEqual(expect.arrayContaining(["Indexer", "Deployment server", "License manager"]));
    expect(row.objects.some((e) => e.type === "instance")).toBe(true);
  });

  it("lists an Edge Processor or Cloud stack once however many stacks name it", () => {
    expect(rows.filter((r) => r.roles.includes("Edge Processor"))).toHaveLength(1);
    expect(rows.filter((r) => r.objects.some((e) => e.type === "splunkCloudTenant"))).toHaveLength(1);
    // and the Splunk Cloud stack built over ACS, a row of its own
    expect(rows.filter((r) => r.roles.includes("Splunk Cloud") && r.built.some((i) => i.id === "acme-cloud"))).toHaveLength(1);
    expect(by("acme.api.scs.splunk.com").version).toBe("10.6.2.5");
  });

  it("marks the stack with the Stream app, and what a Stream forwarder sends", () => {
    expect(rows.find((r) => r.built.some((i) => i.id === "acme-stg"))!.roles).toContain("Stream app");
    const fwd = by("streamfwd-dmz-01");
    expect(fwd.streams).toEqual(["stream:dns", "stream:http", "stream:http_slow"]);
    expect(fwd.streamEvents).toBeGreaterThan(0);
  });

  it("leaves out hosts that only send data", () => {
    expect(rows.some((r) => r.roles.length === 1 && r.roles[0] === "Sends data")).toBe(false);
  });

  it("counts roles and versions", () => {
    expect(roleCounts(rows).find(([r]) => r === "Universal forwarder")?.[1]).toBe(6); // uf-eu-02: a client in no server class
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

describe("servers a stack reaches", () => {
  it("joins a Splunk server with the forwarder of the same machine, with its resources and state", () => {
    const b = {
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "a", name: "A", kind: "splunkEnterprise", roles: ["search_head"], properties: { serverName: "sh1" } }],
      entities: [
        { id: "a:splunkServer:idx1", type: "splunkServer", name: "idx1", product: "splunk", instance: "a",
          properties: { hostname: "idx1.example", roles: ["indexer", "cluster_slave"], version: "9.4.1", os: "Linux", cpuCores: 32, memoryMB: 65536, clusterLabel: "prod", site: "site1",
            observed: { searchPeerStatus: "Down", cpuUsedPct: 40, health: "yellow" } },
          health: { status: "critical", checks: [{ check: "serverDown", status: "critical", message: "down" }] } },
        { id: "a:forwarder:idx1", type: "forwarder", name: "idx1", product: "splunk", instance: "a", properties: { fwdType: "full", version: "9.4.1" } },
        { id: "a:splunkServer:sh1", type: "splunkServer", name: "sh1", product: "splunk", instance: "a", properties: { roles: ["search_head"], thisServer: true, splunkServerOf: ["a"] } },
      ],
      edges: [{ from: "a:splunkServer:idx1", to: "a:forwarder:idx1", type: "sameMachine", origin: "inferred" }],
    } as unknown as CatalogBundle;
    const rows = servers(new Catalog(b));
    const idx = rows.find((r) => r.name === "idx1.example")!;
    expect(idx.roles).toEqual(["Indexer", "Cluster peer", "Heavy forwarder"]);
    expect([idx.cpuCores, idx.memoryMB, idx.clusterLabel, idx.site, idx.cpuUsedPct, idx.splunkdHealth]).toEqual([32, 65536, "prod", "site1", 40, "yellow"]);
    expect(idx.states).toEqual(["search peer: Down"]);
    expect(idx.health).toBe("critical");
    // The stack's own server and the stack are one row.
    const sh = rows.filter((r) => r.name === "sh1");
    expect(sh).toHaveLength(1);
    expect(sh[0].built.map((i) => i.id)).toEqual(["a"]);
  });
});

describe("indexAndForwardOf", () => {
  it("says whether a server indexes what it forwards, and which setting says so", () => {
    expect(indexAndForwardOf({ indexAndForward: true, indexesLocally: true, tcpoutDefaultGroups: ["idx"] })).toBe("Yes (indexAndForward = true); forwards to idx");
    expect(indexAndForwardOf({ indexAndForward: true, localIndexing: false, indexesLocally: false, tcpoutDefaultGroups: ["idx"] })).toBe("No ([indexAndForward] index = false); forwards to idx");
    expect(indexAndForwardOf({ localIndexing: true, selectiveIndexing: true, indexesLocally: true, tcpoutDefaultGroups: ["idx"] })).toBe("Yes ([indexAndForward] index = true, only events routed to local); forwards to idx");
    // Nothing forwarded (an indexer): nothing to say.
    expect(indexAndForwardOf({ localIndexing: true, indexesLocally: true })).toBeUndefined();
    expect(indexAndForwardOf({})).toBeUndefined();
  });
});
