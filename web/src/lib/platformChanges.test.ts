import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { buildChanges, combineChanges } from "./changes";
import { countByType, platformChanges, platformCsv, platformEmpty, roleLabels } from "./platformChanges";

const ent = (id: string, properties: Record<string, unknown>, displayName?: string) => {
  const [instance, type, ...rest] = id.split(":");
  return { id, type, name: rest.join(":"), instance, product: "splunk", properties, ...(displayName ? { displayName } : {}) };
};

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-03T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "Stack", kind: "splunkEnterprise" }],
  entities: [
    ent("s:forwarder:uf1", { version: "9.4.0" }),
    ent("s:forwarder:uf2", { version: "9.4.0" }),
    ent("s:forwarder:uf3", { version: "9.4.0" }),
    ent("s:splunkServer:idx1", { version: "9.4.0", roles: ["indexer", "cluster_slave"] }),
    ent("s:splunkServer:sh2", { roles: ["search_head", "shc_member"] }),
    ent("s:deploymentClient:G1", { splunkVersion: "9.4.0", serverClasses: ["all", "web"] }, "web-01"),
    ent("s:deploymentClient:G2", { serverClasses: ["linux"] }, "new-01"),
    ent("s:macro:m", { definition: "x" }),
  ],
  edges: [],
  changes: {
    previousGeneratedAt: "2026-11-02T00:00:00Z",
    added: ["s:splunkServer:sh2", "s:deploymentClient:G2", "s:macro:m"],
    modified: ["s:forwarder:uf1", "s:forwarder:uf2", "s:splunkServer:idx1", "s:deploymentClient:G1", "s:forwarder:uf3"],
    removed: [
      { id: "s:splunkServer:idx0", type: "splunkServer", name: "idx0", roles: ["indexer", "search_peer"] },
      { id: "s:forwarder:old", type: "forwarder", name: "old" },
      { id: "s:deploymentClient:G0", type: "deploymentClient", name: "G0", serverClasses: ["linux"] },
    ],
    details: {
      "s:forwarder:uf1": [{ key: "properties.version", before: "9.2.1", after: "9.4.0" }],
      "s:forwarder:uf2": [{ key: "properties.version", before: "9.2.1", after: "9.4.0" }],
      "s:splunkServer:idx1": [
        { key: "properties.version", before: "9.3.2", after: "9.4.0" },
        { key: "properties.roles", before: "[\"indexer\"]", after: "[\"cluster_slave\",\"indexer\"]", added: ["cluster_slave"], removed: [] },
      ],
      "s:deploymentClient:G1": [
        { key: "properties.splunkVersion", before: "9.2.1", after: "9.4.0" },
        { key: "properties.serverClasses", before: "[\"all\"]", after: "[\"all\",\"web\"]", added: ["web"], removed: [] },
      ],
    },
  },
} as unknown as CatalogBundle;

const cat = new Catalog(bundle);
const range = combineChanges(buildChanges(cat), 0, 1)!;
const p = platformChanges(cat, range);

describe("platform changes", () => {
  it("groups version moves from -> to, the biggest first", () => {
    expect(p.versionMoves.map((m) => [m.from, m.to, m.items.length])).toEqual([["9.2.1", "9.4.0", 3], ["9.3.2", "9.4.0", 1]]);
    expect(countByType(p.versionMoves[0].items)).toEqual([["forwarder", 2], ["deploymentClient", 1]]);
    // A deployment client is named by its host name, not its GUID.
    expect(p.versionMoves[0].items.map((m) => m.name)).toContain("web-01");
  });
  it("lists servers added and removed by role, with roles kept for removed ones", () => {
    const byRole = Object.fromEntries(p.servers.map((g) => [g.role, [g.added.map((m) => m.name), g.removed.map((m) => m.name)]]));
    expect(byRole["Search head"]).toEqual([["sh2"], []]);
    expect(byRole["SHC member"]).toEqual([["sh2"], []]);
    expect(byRole["Indexer"]).toEqual([[], ["idx0"]]);
    expect(byRole["Search peer"]).toEqual([[], ["idx0"]]);
    expect(p.servers.find((g) => g.role === "Indexer")!.removed[0].present).toBe(false);
  });
  it("lists role changes of servers that stayed", () => {
    expect(p.roleChanges).toHaveLength(1);
    expect(p.roleChanges[0]).toMatchObject({ gained: ["Cluster peer"], lost: [] });
  });
  it("lists forwarders and deployment clients new and gone", () => {
    expect(p.fleet.added.map((m) => m.name)).toEqual(["new-01"]);
    expect(p.fleet.removed.map((m) => m.name).sort()).toEqual(["G0", "old"]);
  });
  it("lists server class membership: joined (changed or new clients) and left (removed ones)", () => {
    const by = Object.fromEntries(p.serverClasses.map((c) => [c.serverClass, [c.joined.map((m) => m.name), c.left.map((m) => m.name)]]));
    expect(by.web).toEqual([["web-01"], []]);
    expect(by.linux).toEqual([["new-01"], ["G0"]]);
  });
  it("counts modified machines without details, and ignores other types", () => {
    expect(p.noDetails).toBe(1); // uf3
    expect(platformEmpty(p)).toBe(false);
  });
  it("writes every line as CSV", () => {
    const csv = platformCsv(p, () => "Stack");
    expect(csv.split("\n")[0]).toBe('"Change","Machine","Type","Stack","Before","After"');
    expect(csv).toContain('"Version","uf1","forwarder","Stack","9.2.1","9.4.0"');
    expect(csv).toContain('"Joined server class","web-01","deploymentClient","Stack","","web"');
  });
  it("names roles once each", () => {
    expect(roleLabels(["cluster_slave", "cluster_peer", "kv_store", "odd_role"])).toEqual(["Cluster peer", "KV store", "odd_role"]);
  });
  it("is empty without platform changes", () => {
    const q = platformChanges(cat, { ...range, added: ["s:macro:m"], modified: [], removed: [], details: {} });
    expect(platformEmpty(q)).toBe(true);
  });
});

describe("platform changes, removed clients", () => {
  it("names a removed deployment client by its host name when the build kept it", () => {
    const q = platformChanges(cat, { ...range, added: [], modified: [], details: {}, removed: [{ id: "s:deploymentClient:G9", type: "deploymentClient", name: "G9", displayName: "old-web-09", serverClasses: ["web"] }] });
    expect(q.fleet.removed.map((m) => m.name)).toEqual(["old-web-09"]);
  });
});
