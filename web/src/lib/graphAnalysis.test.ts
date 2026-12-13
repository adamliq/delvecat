import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { finish } from "./sliced";
import { BUSY_LINKS, CHAINS, commonGround, dependencyGraph, findIslands, findLoops, followChains, jaccard, nearDuplicates, reliance, splShingles, topRelied } from "./graphAnalysis";

const ent = (id: string, props: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties: props } as unknown as Entity;
};
const bundle = (entities: Entity[], edges: { from: string; to: string; type: string }[]) => new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }, { id: "t", name: "t", kind: "splunkEnterprise" }],
  entities, edges,
} as unknown as CatalogBundle);

const SPL = "index=web sourcetype=access_combined status>=500 | stats count by host, uri_path | where count > 10 | sort - count";

const c = bundle([
  ...["s:index:web", "s:input:monitor", "s:macro:m1", "s:macro:m2", "s:macro:self", "s:lookup:tracker", "s:dashboard:ops",
    "s:role:r1", "s:role:r2", "s:eventtype:lonely", "s:macro:lonely_m", "s:lookup:unused"].map((id) => ent(id)),
  ent("s:savedSearch:errors", { search: SPL }),
  ent("s:savedSearch:errors_copy", { search: SPL.replace("> 10", "> 10 ").toUpperCase() }),
  ent("s:savedSearch:errors_more", { search: `${SPL} | head 20` }),
  ent("t:savedSearch:errors", { search: SPL }),
  ent("s:savedSearch:tracker", { search: "| inputlookup tracker | append [search index=web | stats count] | outputlookup tracker" }),
  ent("s:correlationSearch:brute", { search: "| tstats count from datamodel=Authentication by src | where count > 50" }),
], [
  { from: "s:input:monitor", to: "s:index:web", type: "feeds" },
  { from: "s:savedSearch:errors", to: "s:index:web", type: "reads" },
  { from: "s:savedSearch:errors", to: "s:macro:m1", type: "uses" },
  { from: "s:savedSearch:errors_copy", to: "s:index:web", type: "reads" },
  { from: "s:savedSearch:errors_copy", to: "s:macro:m1", type: "uses" },
  { from: "s:macro:m1", to: "s:macro:m2", type: "uses" },
  { from: "s:macro:m2", to: "s:macro:m1", type: "uses" },
  { from: "s:macro:self", to: "s:macro:self", type: "uses" },
  { from: "s:savedSearch:tracker", to: "s:lookup:tracker", type: "reads" },
  { from: "s:savedSearch:tracker", to: "s:lookup:tracker", type: "writes" },
  { from: "s:savedSearch:tracker", to: "s:index:web", type: "reads" },
  { from: "s:correlationSearch:brute", to: "s:index:web", type: "reads" },
  { from: "s:correlationSearch:brute", to: "s:macro:m1", type: "uses" },
  { from: "s:dashboard:ops", to: "s:savedSearch:errors", type: "uses" },
  { from: "s:dashboard:ops", to: "s:dashboard:ops", type: "drillsInto" },
  { from: "s:role:r1", to: "s:role:r2", type: "inherits" },
  { from: "s:role:r2", to: "s:role:r1", type: "inherits" },
  { from: "s:eventtype:lonely", to: "s:macro:lonely_m", type: "uses" },
]);

describe("dependency analysis", () => {
  it("counts each dependency once, whatever links stand for it", () => {
    const g = finish(dependencyGraph(c));
    const t = c.numberOf("s:savedSearch:tracker")!, l = c.numberOf("s:lookup:tracker")!;
    const downOfLookup = [...g.down.slice(g.downStart[l], g.downStart[l + 1])];
    expect(downOfLookup).toEqual([t]);
  });

  it("finds loops: definitions, roles, a search reading what it writes, and objects using themselves", () => {
    const loops = finish(findLoops(c));
    expect(loops.map((l) => [l.kind, l.members.map((e) => e.name).sort().join(",")])).toEqual([
      ["definitions", "m1,m2"],
      ["definitions", "self"],
      ["roles", "r1,r2"],
      ["selfUpdating", "tracker,tracker"],
    ]);
  });

  it("ranks what the most depends on", () => {
    const r = finish(reliance(c));
    const top = topRelied(c, r);
    // Weight passes on to what is depended on: the input feeding the index every search reads
    // ranks with it; a loop (m1, m2) keeps its weight, as in PageRank.
    expect(top.slice(0, 4).map((x) => x.entity.name).sort()).toEqual(["m1", "m2", "monitor", "web"]);
    expect(top.find((x) => x.entity.name === "web")?.dependents).toBe(4);
    expect(topRelied(c, r, "macro").map((x) => x.entity.name)).toContain("m1");
    expect(r.samples).toBeGreaterThan(0);
  });

  it("finds groups cut off from indexed data", () => {
    const i = finish(findIslands(c));
    expect(i.islands.map((x) => x.members.map((e) => e.name))).toEqual([["lonely", "lonely_m"]]);
    expect(i.unlinked).toBeGreaterThan(0); // the unused lookup, the copy on stack t
  });

  it("groups near-duplicate searches on one stack, and says which are identical", () => {
    expect(jaccard(splShingles("a b c"), splShingles("A  b c"))).toBe(1);
    const groups = finish(nearDuplicates(c));
    expect(groups.map((g) => [g.members.map((e) => `${e.instance}:${e.name}`), g.identical])).toEqual([
      [["s:errors", "s:errors_copy", "s:errors_more"], false],
    ]);
    expect(finish(nearDuplicates(c, 0.99)).map((g) => [g.members.map((e) => e.name), g.identical])).toEqual([[["errors", "errors_copy"], true]]);
  });

  it("says what two objects both depend on, and what depends on both", () => {
    const g = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute");
    expect(g.up.map((x) => [x.entity.name, x.a, x.b])).toEqual([["m1", 1, 1], ["web", 1, 1], ["m2", 2, 2], ["monitor", 2, 2]]);
    const busy = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute", 6, 3);
    expect(busy.busy.map((e) => e.name)).toContain("web");
    expect(busy.up.find((x) => x.entity.name === "web")?.busy).toBe(true);
    expect(busy.up.some((x) => x.entity.name === "monitor")).toBe(false);
  });

  it("follows chains of a given shape and says where they stop", () => {
    const rows = finish(followChains(c, CHAINS.find((t) => t.id === "data-detections")!));
    expect(rows.map((r) => [r.start.name, r.ends, r.example?.map((e) => e.name)])).toEqual([["web", 1, ["web", "brute"]]]);
    const inputs = finish(followChains(c, CHAINS.find((t) => t.id === "inputs-indexes")!));
    expect(inputs.map((r) => [r.start.name, r.ends])).toEqual([["monitor", 1]]);
  });

  it("finds large groups of copies, and templated searches told apart by one number", () => {
    const copies = Array.from({ length: 60 }, (_, i) => ent(`s:savedSearch:copy${i}`, { search: SPL }));
    const templated = Array.from({ length: 52 }, (_, i) => ent(`s:savedSearch:t${i}`, { search: `index=fw action=blocked | stats count by src, dest | where count > ${i} | sort - count | head 100` }));
    const big = bundle([...copies, ...templated], []);
    const groups = finish(nearDuplicates(big));
    expect(groups.map((g) => [g.members.length, g.identical])).toEqual([[60, true], [52, false]]);
  });

  it("counts objects in no relationship, lists every island without data, and keeps ties", () => {
    const c2 = bundle(["s:macro:a1", "s:macro:a2", "s:macro:b1", "s:macro:b2", "s:lookup:x", "s:lookup:y"].map((id) => ent(id)), [
      { from: "s:macro:a1", to: "s:macro:a2", type: "uses" }, { from: "s:macro:b1", to: "s:macro:b2", type: "uses" },
    ]);
    const r = finish(findIslands(c2));
    expect(r.islands.map((x) => x.members.map((e) => e.name))).toEqual([["a1", "a2"], ["b1", "b2"]]);
    expect(r.unlinked).toBe(2);
  });

  it("tells several searches round one store from a feedback loop, and one search's loop through a macro", () => {
    const c3 = bundle(["s:index:notable", "s:index:summary", "s:macro:sm"].map((id) => ent(id)).concat(
      ["s:correlationSearch:a", "s:correlationSearch:b", "s:savedSearch:gen"].map((id) => ent(id))), [
      { from: "s:correlationSearch:a", to: "s:index:notable", type: "reads" }, { from: "s:correlationSearch:a", to: "s:index:notable", type: "writes" },
      { from: "s:correlationSearch:b", to: "s:index:notable", type: "reads" }, { from: "s:correlationSearch:b", to: "s:index:notable", type: "writes" },
      { from: "s:savedSearch:gen", to: "s:index:summary", type: "writes" }, { from: "s:macro:sm", to: "s:index:summary", type: "reads" },
      { from: "s:savedSearch:gen", to: "s:macro:sm", type: "uses" },
    ]);
    expect(finish(findLoops(c3)).map((l) => [l.kind, l.size])).toEqual([["sharedStore", 3], ["selfUpdating", 3]]);
  });

  it("goes through objects of the start's own type, and says more only past the limit", () => {
    const c4 = bundle(["s:index:raw", "s:index:summary", "s:savedSearch:gen", "s:kvCollection:kv", "s:lookup:kvl", "s:dashboard:d"].map((id) => ent(id))
      .concat(Array.from({ length: 2 }, (_, i) => ent(`s:correlationSearch:d${i}`))), [
      { from: "s:savedSearch:gen", to: "s:index:raw", type: "reads" }, { from: "s:savedSearch:gen", to: "s:index:summary", type: "writes" },
      { from: "s:correlationSearch:d0", to: "s:index:summary", type: "reads" }, { from: "s:correlationSearch:d1", to: "s:index:summary", type: "reads" },
      { from: "s:lookup:kvl", to: "s:kvCollection:kv", type: "uses" }, { from: "s:dashboard:d", to: "s:lookup:kvl", type: "uses" },
    ]);
    const rows = finish(followChains(c4, CHAINS.find((t) => t.id === "data-detections")!, 8, Infinity, 2));
    expect(rows.find((r) => r.start.name === "raw")).toMatchObject({ ends: 2, capped: false });
    const kv = finish(followChains(c4, CHAINS.find((t) => t.id === "lookups-dashboards")!));
    expect(kv.find((r) => r.start.name === "kv")?.ends).toBe(1);
  });

  it("notes a busy object even at the last step", () => {
    const busy = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute", 1, 3);
    expect(busy.up.find((x) => x.entity.name === "web")?.busy).toBe(true);
  });
  it("gives a failed shared run's error to every page waiting on it, then starts afresh", () => {
    const fresh = bundle([ent("s:index:x"), ent("s:savedSearch:y")], [{ from: "s:savedSearch:y", to: "s:index:x", type: "reads" }]);
    const waiting = reliance(fresh);
    waiting.next(); // reliance pauses after each PageRank round: this page now waits on the run
    const real = fresh.entityOfNumber.bind(fresh);
    fresh.entityOfNumber = () => { throw new Error("boom"); };
    expect(() => finish(reliance(fresh))).toThrow("boom");
    fresh.entityOfNumber = real;
    expect(() => finish(waiting)).toThrow("boom");
    expect(finish(reliance(fresh)).samples).toBeGreaterThanOrEqual(0);
  });

  it("says when there are more in common than listed, not when there are exactly as many", () => {
    const g = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute", 6, BUSY_LINKS, 1);
    expect([g.up.length, g.upMore]).toEqual([1, true]);
    const all = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute").up.length;
    const exact = commonGround(c, "s:savedSearch:errors", "s:correlationSearch:brute", 6, BUSY_LINKS, all);
    expect([exact.up.length, exact.upMore]).toEqual([all, false]);
  });
  it("always goes through the two picked, even a busy one", () => {
    const readers = Array.from({ length: 5 }, (_, i) => ent(`s:savedSearch:r${i}`));
    const cb = bundle([ent("s:index:web"), ent("s:input:mon"), ent("s:savedSearch:a"), ...readers], [
      { from: "s:input:mon", to: "s:index:web", type: "feeds" },
      { from: "s:savedSearch:a", to: "s:index:web", type: "reads" },
      ...readers.map((r) => ({ from: r.id, to: "s:index:web", type: "reads" })),
    ]);
    const g = commonGround(cb, "s:savedSearch:a", "s:index:web", 6, 3);
    expect(g.up.map((x) => x.entity.name)).toEqual(["mon"]);
    expect(g.busy).toEqual([]);
  });
});
