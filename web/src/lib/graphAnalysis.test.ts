import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { finish } from "./sliced";
import { CHAINS, commonGround, dependencyGraph, findIslands, findLoops, followChains, jaccard, nearDuplicates, reliance, splShingles, topRelied } from "./graphAnalysis";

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
});
