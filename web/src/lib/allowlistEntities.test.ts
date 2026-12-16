import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { allowlistEntities, allowlistSignature, fetchStaticAllowlists, withAllowlists } from "./allowlistEntities";
import { parseDescriptions, type AllowlistEntry, type AllowlistNote } from "./cloudAllowlist";

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-01-01", instances: [{ id: "sh", name: "Search head", kind: "splunkEnterprise" }, { id: "acme", name: "Acme cloud", kind: "splunkCloud" }],
  entities: [{ id: "acme:index:main", type: "index", instance: "acme", name: "main" }], edges: [],
} as unknown as CatalogBundle;

const row = (feature: string, subnet: string, extra: Partial<AllowlistEntry> = {}): AllowlistEntry =>
  ({ _key: `ipallow-${feature}~acme~${subnet}`, kind: "cloudIpAllowlist", feature, subnet, stack: "acme", at: "2026-02-01T00:00:00Z", ...extra });

describe("IP allow list entries as catalog objects", () => {
  it("makes one object per stack, feature and subnet, with its description and where it came from", () => {
    const rows = [
      row("s2s", "198.51.100.0/24", { by: "ana" }),
      row("s2s", "198.51.100.0/24", { _key: "ipallow-acs-s2s~acme~198.51.100.0_24", source: "acs", acsStack: "acme" }),
      row("hec", "0.0.0.0/0"),
    ];
    const notes: AllowlistNote[] = [{ _key: "ipnote-s2s~198.51.100.0_24", kind: "cloudIpAllowlistNote", feature: "s2s", subnet: "198.51.100.0/24", description: "DC forwarders", at: "x" }];
    const es = allowlistEntities(bundle, rows, notes);
    expect(es.map((e) => e.id).sort()).toEqual(["acme:ipAllowlistSubnet:hec~0.0.0.0/0", "acme:ipAllowlistSubnet:s2s~198.51.100.0/24"]);
    const s2s = es.find((e) => e.name === "198.51.100.0/24")!;
    expect(s2s).toMatchObject({ type: "ipAllowlistSubnet", instance: "acme", displayName: "198.51.100.0/24 (s2s)", description: "DC forwarders" });
    expect(s2s.properties).toMatchObject({ feature: "s2s", useCase: "Indexer ingestion", port: "9997", from: ["Imported", "Read from ACS"], acsStack: "acme" });
    const hec = es.find((e) => e.name === "0.0.0.0/0")!;
    expect(hec.description).toBeUndefined();
    expect(hec.properties).toMatchObject({ check: "open to every address" });
  });

  it("puts an entry with no known stack on the only Splunk Cloud stack, and replaces earlier entries", () => {
    const b = withAllowlists(bundle, [row("hec", "203.0.113.0/24", { stack: undefined })], []);
    expect(b.entities.filter((e) => e.type === "ipAllowlistSubnet").map((e) => e.instance)).toEqual(["acme"]);
    expect(b.entities).toHaveLength(2);
    const again = withAllowlists(b, [], []);
    expect(again.entities.some((e) => e.type === "ipAllowlistSubnet")).toBe(false);
    expect(withAllowlists(bundle, [], [])).toBe(bundle);
  });

  it("changes its signature when a description changes", () => {
    const rows = [row("hec", "0.0.0.0/0")];
    const n = (d: string): AllowlistNote[] => [{ _key: "k", kind: "cloudIpAllowlistNote", feature: "hec", subnet: "0.0.0.0/0", description: d, at: "x" }];
    expect(allowlistSignature(rows, n("a"))).not.toBe(allowlistSignature(rows, n("b")));
  });

  it("reads the entries and descriptions next to a catalog outside Splunk", async () => {
    const files: Record<string, string> = {
      "ip-allowlists.csv": "stack,feature,subnet\nacme,s2s,198.51.100.0/24\nacme,hec,203.0.113.10\n",
      "ip-allowlist-descriptions.csv": "feature,subnet,description\ns2s,198.51.100.0/24,DC forwarders\nhec,203.0.113.10/32,Payment app\nhec,192.0.2.1,No such entry\n",
    };
    const fetchFn = async (url: string) => {
      const name = url.split("/").pop()!;
      return files[name] ? new Response(files[name]) : new Response("<html>", { status: 200 });
    };
    const { rows, notes } = await fetchStaticAllowlists("http://x/catalog/catalog.json", "2026-01-01", fetchFn);
    expect(rows.map((r) => [r.stack, r.feature, r.subnet])).toEqual([["acme", "s2s", "198.51.100.0/24"], ["acme", "hec", "203.0.113.10/32"]]);
    expect(notes.map((n) => n.description).sort()).toEqual(["DC forwarders", "Payment app"]);
  });
});

describe("allow list descriptions", () => {
  const entries = [{ feature: "s2s", subnet: "198.51.100.0/24" }, { feature: "hec", subnet: "203.0.113.10/32" }];

  it("matches by feature and subnet, with three headings the third description", () => {
    const r = parseDescriptions("subnet,feature,description\n198.51.100.0/24,Indexer ingestion,DC forwarders\n203.0.113.10,hec,Owner ana@example.com\n203.0.113.10,s2s,wrong feature\n", entries);
    expect(r.notes.map((n) => [n.feature, n.subnet, n.description])).toEqual([
      ["s2s", "198.51.100.0/24", "DC forwarders"], ["hec", "203.0.113.10/32", "Owner <user>"],
    ]);
    expect(r.unmatched).toBe(1);
    expect(r.problems).toEqual(["Line 4: no s2s allow list entry has 203.0.113.10/32."]);
  });

  it("needs the third heading to be description, and refuses secrets whole", () => {
    expect(parseDescriptions("feature,subnet,notes\ns2s,198.51.100.0/24,x", entries).problems[0]).toMatch(/third called description/);
    expect(parseDescriptions("feature,subnet\ns2s,198.51.100.0/24", entries).notes).toEqual([]);
    const secret = parseDescriptions("feature,subnet,description\ns2s,198.51.100.0/24,password=hunter2", entries);
    expect(secret.notes).toEqual([]);
    expect(secret.problems[0]).toMatch(/nothing was imported/);
  });

  it("says what a row lacks", () => {
    const r = parseDescriptions("feature,subnet,description\nssh,198.51.100.0/24,x\ns2s,not-an-ip,x\ns2s,198.51.100.0/24,\n", entries);
    expect(r.notes).toEqual([]);
    expect(r.problems).toEqual([
      'Line 2: "ssh" is not an IP allowlist feature.', 'Line 3: "not-an-ip" is not an IP address or subnet.', "Line 4: no description.",
    ]);
  });
});

describe("the demo's IP allow list entries", () => {
  it("are on its Splunk Cloud stack, with descriptions for all but one", async () => {
    const { readFileSync } = await import("node:fs");
    const { demoBundle } = await import("./demoCatalog.testutil");
    const read = (n: string) => readFileSync(new URL(`../../../ingestion/tests/fixtures/${n}`, import.meta.url), "utf8");
    const files: Record<string, string> = { "ip-allowlists.csv": read("ip-allowlists.csv"), "ip-allowlist-descriptions.csv": read("ip-allowlist-descriptions.csv") };
    const { rows, notes } = await fetchStaticAllowlists("https://x.test/catalog/catalog.json", "t", async (u) => new Response(files[u.split("/").pop()!] ?? "", { status: files[u.split("/").pop()!] ? 200 : 404 }));
    expect(rows).toHaveLength(8);
    expect(notes).toHaveLength(7);
    const b = withAllowlists(demoBundle(), rows, notes);
    const es = b.entities.filter((e) => e.type === "ipAllowlistSubnet");
    expect(es).toHaveLength(8);
    expect(new Set(es.map((e) => e.instance))).toEqual(new Set(["acme-cloud"]));
    expect(es.filter((e) => e.description)).toHaveLength(7);
  });
});
