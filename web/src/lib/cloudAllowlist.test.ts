import { describe, expect, it } from "vitest";
import {
  allowlistCsvRows, allowlistStore, entryNotes, featureOf, fromAcs, FEATURES, groupCounts, groupLabel, groupWarning, parseAllowlist, parseSubnet, subnetSize, type AllowlistEntry,
} from "./cloudAllowlist";

describe("Splunk Cloud IP allowlists", () => {
  it("knows the eight ACS features with their port and use case", () => {
    expect(FEATURES.map((f) => f.feature)).toEqual(["acs", "search-api", "hec", "s2s", "search-ui", "idm-ui", "idm-api", "federated-search"]);
    expect(FEATURES.find((f) => f.feature === "s2s")).toMatchObject({ useCase: "Indexer ingestion", port: "9997" });
    expect(featureOf("Search_API")).toBe("search-api");
    expect(featureOf("Indexer ingestion")).toBe("s2s");
    expect(featureOf("HEC access for ingestion")).toBe("hec");
    expect(featureOf("ssh")).toBeUndefined();
  });

  it("reads subnets and single addresses, IPv4 and IPv6", () => {
    expect(parseSubnet("198.51.100.0/24")).toMatchObject({ cidr: "198.51.100.0/24", version: 4, hostBits: false });
    expect(parseSubnet("203.0.113.7")).toMatchObject({ cidr: "203.0.113.7/32", prefix: 32 });
    expect(parseSubnet("10.1.2.3/8")).toMatchObject({ cidr: "10.0.0.0/8", hostBits: true });
    expect(parseSubnet("2001:DB8:0:0::/32")).toMatchObject({ cidr: "2001:db8::/32", version: 6 });
    expect(parseSubnet("2001:db8::1")?.cidr).toBe("2001:db8::1/128");
    expect(parseSubnet("::ffff:192.0.2.1")?.cidr).toBe("::ffff:c000:201/128");
    for (const bad of ["300.1.1.1", "1.2.3.4/33", "2001:db8::1::2", "host.example", "1.2.3", ""]) expect(parseSubnet(bad)).toBeUndefined();
    expect(subnetSize({ version: 4, prefix: 24 })).toBe("256 addresses");
    expect(subnetSize({ version: 4, prefix: 0 })).toBe("every address");
  });

  it("reads the ACS list of every feature", () => {
    const r = parseAllowlist(JSON.stringify({ s2s: { subnets: ["198.51.100.0/24", "203.0.113.5"] }, hec: { subnets: [] }, "search-api": { subnets: ["192.0.2.0/28"] } }), { stack: "acme-cloud" });
    expect(r.problems).toEqual([]);
    expect(r.entries.map((e) => [e.feature, e.subnet, e.stack])).toEqual([
      ["s2s", "198.51.100.0/24", "acme-cloud"], ["s2s", "203.0.113.5/32", "acme-cloud"], ["search-api", "192.0.2.0/28", "acme-cloud"],
    ]);
  });

  it("reads one feature's list with the feature chosen", () => {
    expect(parseAllowlist('{"subnets":["198.51.100.0/24"]}', { feature: "hec" }).entries[0]).toMatchObject({ feature: "hec", subnet: "198.51.100.0/24" });
    expect(parseAllowlist('{"subnets":["198.51.100.0/24"]}').problems[0]).toMatch(/no feature/);
  });

  it("reads CSV with or without a header, and space-separated lines", () => {
    const withHeader = parseAllowlist("Use case;IP address\nIndexer ingestion;198.51.100.0/24\nSearch head API access;192.0.2.1\n");
    expect(withHeader.entries.map((e) => `${e.feature} ${e.subnet}`)).toEqual(["s2s 198.51.100.0/24", "search-api 192.0.2.1/32"]);
    expect(parseAllowlist("hec,203.0.113.0/24\nacs,192.0.2.0/24").entries).toHaveLength(2);
    expect(parseAllowlist("s2s 198.51.100.0/24\nhec 203.0.113.9").entries.map((e) => e.feature)).toEqual(["s2s", "hec"]);
    expect(parseAllowlist("198.51.100.0/24\n203.0.113.0/24", { feature: "s2s" }).entries).toHaveLength(2);
  });

  it("says what it could not read, and refuses secrets", () => {
    const r = parseAllowlist("feature,subnet\nssh,198.51.100.0/24\ns2s,not-an-ip\ns2s,10.1.2.3/8");
    expect(r.entries.map((e) => e.subnet)).toEqual(["10.0.0.0/8"]);
    expect(r.problems.join(" | ")).toMatch(/"ssh" is not an IP allowlist feature.*not an IP address.*host bits set; kept as 10.0.0.0\/8/);
    expect(parseAllowlist("feature,subnet,password\ns2s,198.51.100.0/24,x").entries).toEqual([]);
    expect(parseAllowlist('{"s2s": {"subnets": ["1.2.3.4"]}, "token": "abc"}').entries).toEqual([]);
  });

  it("notes subnets a feature does not take, and wide ones", () => {
    expect(entryNotes("acs", parseSubnet("2001:db8::/48"))).toEqual(["acs takes IPv4 subnets only"]);
    expect(entryNotes("federated-search", parseSubnet("198.51.100.0/24"))).toEqual(["federated-search takes IPv6 subnets only"]);
    expect(entryNotes("s2s", parseSubnet("0.0.0.0/0"))).toEqual(["open to every address"]);
    expect(entryNotes("hec", parseSubnet("10.0.0.0/6"))).toEqual(["a very wide subnet"]);
    expect(entryNotes("s2s", parseSubnet("198.51.100.0/24"))).toEqual([]);
  });

  it("writes CSV rows with what each feature is for", () => {
    const rows = parseAllowlist("hec,203.0.113.0/24\ns2s,198.51.100.0/24").entries.map((e) => ({ ...e, at: "" }) as AllowlistEntry);
    expect(allowlistCsvRows(rows)[0]).toEqual([undefined, "hec", "HEC access for ingestion", "203.0.113.0/24", "IPv4", "443", "inbound", expect.stringMatching(/HTTP data/), "Indexer (Single Instance on a single-instance stack)", undefined]);
    expect(allowlistCsvRows(rows)[1][1]).toBe("s2s"); // features in the table's order
  });

  it("keeps them in the app's KV collection, by kind", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "pub" } }] }));
      if (!init?.method) return new Response(JSON.stringify([{ _key: "ipallow-s2s~~1.2.3.0_24", kind: "cloudIpAllowlist", feature: "s2s", subnet: "1.2.3.0/24", at: "x" }, { _key: "bad", kind: "cloudIpAllowlist", feature: "ssh", subnet: "1.2.3.4/32", at: "x" }]));
      return new Response("{}");
    };
    const store = allowlistStore(fetchFn);
    expect((await store.list()).map((r) => r.feature)).toEqual(["s2s"]);
    expect(decodeURIComponent(calls[0].url)).toContain('query={"kind":"cloudIpAllowlist"}');
    await store.save(parseAllowlist("s2s,198.51.100.0/24").entries);
    const save = calls.find((c) => c.url.includes("batch_save"))!;
    expect(JSON.parse(String(save.init!.body))[0]).toMatchObject({ kind: "cloudIpAllowlist", feature: "s2s", subnet: "198.51.100.0/24" });
    await store.removeAll();
    // Only the imported ones: never those a build read from ACS.
    expect(decodeURIComponent(calls.at(-1)!.url)).toContain('query={"kind":"cloudIpAllowlist","source":{"$ne":"acs"}}');
    await expect(store.remove("demo-catalog")).rejects.toThrow(/Not an imported/);
    await expect(store.remove("ipallow-acs-hec~acme~0.0.0.0_0")).rejects.toThrow(/Not an imported/);
    const before = calls.length;
    await store.remove("ipallow-acs~~1.2.3.0_24"); // an imported subnet of the acs feature
    expect(calls.length).toBe(before + 1);
  });

  it("lists the subnets a build read from ACS with the imported ones", async () => {
    const fetchFn = async () => new Response(JSON.stringify([
      { _key: "ipallow-acs-hec~acme~0.0.0.0_0", kind: "cloudIpAllowlist", source: "acs", feature: "hec", subnet: "0.0.0.0/0", ipVersion: 4, stack: "acme", acsStack: "acme", by: "ana", at: "x" },
      { _key: "ipallow-s2s~acme~1.2.3.0_24", kind: "cloudIpAllowlist", feature: "s2s", subnet: "1.2.3.0/24", stack: "acme", at: "x" },
    ]));
    const rows = await allowlistStore(fetchFn).list();
    expect(rows.map((r) => [r.feature, fromAcs(r)])).toEqual([["hec", true], ["s2s", false]]);
  });

  it("counts subnets per allow list group and warns near and over the 230 limit", () => {
    expect(groupLabel("hec")).toBe("Indexer (Single Instance on a single-instance stack)");
    expect(groupLabel("idm-ui")).toBe("IDM");
    expect(groupLabel("acs")).toBe("none");
    const c = groupCounts({ "search-api": 100, "search-ui": 90, hec: 120, s2s: 111, "idm-api": 3, acs: 500 });
    expect(c.map((g) => [g.group, g.count, g.level])).toEqual([
      ["Search head", 190, "near"], ["Indexer", 231, "over"], ["IDM", 3, "ok"], ["Single Instance", 421, "over"],
    ]);
    expect(groupWarning(c[0])).toBe("Search head: 190 of 230 subnets, near the limit (40 left for search-api, search-ui together)");
    expect(groupWarning(c[1])).toMatch(/^Indexer: 231 subnets, over the limit of 230 for hec, s2s together/);
    expect(groupWarning(c[2])).toBeUndefined();
    expect(groupWarning(c[3])).toMatch(/^Single Instance \(if the stack is a single instance\)/);
    expect(groupCounts({ hec: 183 })[1].level).toBe("ok");
    expect(groupCounts({ hec: 184 })[1].level).toBe("near");
    expect(groupCounts({ hec: 230 })[1].level).toBe("near");
  });
});
