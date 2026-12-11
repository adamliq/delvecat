import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { dependents, flow, hasLineage, impact, lineageGraph, narrowing, reach, reachFirst, reachGroups, reliers, upstreamOf } from "./lineage";
import { demoBundle } from "./demoCatalog.testutil";

const ent = (type: EntityType, name: string): Entity => ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i" });
const E = (from: Entity, type: Edge["type"], to: Entity): Edge => ({ from: from.id, to: to.id, type });

const input = ent("input", "hec");
const index = ent("index", "web");
const summary = ent("index", "summary");
const macro = ent("macro", "m");
const rollup = ent("savedSearch", "rollup");
const report = ent("savedSearch", "report");
const dash = ent("dashboard", "d");
const app = ent("app", "a");
const lookup = ent("lookup", "kv");

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities: [input, index, summary, macro, rollup, report, dash, app, lookup],
  edges: [
    E(input, "feeds", index),
    E(rollup, "reads", index),
    E(rollup, "uses", macro),
    E(rollup, "writes", summary),
    E(report, "reads", summary),
    E(dash, "reads", report),
    E(app, "contains", rollup), // structural, not lineage
    E(report, "reads", lookup), // a read/write cycle on the lookup
    E(report, "writes", lookup),
  ],
};
const c = new Catalog(bundle);

describe("lineage", () => {
  it("follows data flow through reads, uses and writes", () => {
    expect(impact(c, index.id).map((e) => e.name).sort()).toEqual(["d", "kv", "report", "rollup", "summary"]);
    expect(upstreamOf(c, dash.id).map((e) => e.name).sort()).toEqual(["hec", "kv", "m", "report", "rollup", "summary", "web"]);
  });

  it("ignores structural edges", () => {
    expect(hasLineage(c, app.id)).toBe(false);
    expect(upstreamOf(c, rollup.id).map((e) => e.name).sort()).toEqual(["hec", "m", "web"]);
  });

  it("places nodes by signed distance and limits depth", () => {
    const g = lineageGraph(c, rollup.id, 1, 1);
    const levels = Object.fromEntries(g.nodes.map((n) => [n.entity.name, n.level]));
    expect(levels).toEqual({ rollup: 0, web: -1, m: -1, summary: 1 });
    expect(g.hasMoreUp).toBe(true); // hec feeds web, one hop further
    expect(g.hasMoreDown).toBe(true); // report reads summary
    expect(g.edges.map((e) => `${e.from.split(":")[2]}>${e.to.split(":")[2]}`).sort()).toEqual(["m>rollup", "rollup>summary", "web>rollup"]);
  });

  it("terminates on cycles", () => {
    const g = lineageGraph(c, report.id, 5, 5);
    expect(g.nodes.find((n) => n.entity.name === "kv")?.level).toBe(-1);
    expect(impact(c, lookup.id).map((e) => e.name).sort()).toEqual(["d", "report"]); // not itself
  });
});

describe("layout", () => {
  it("layers by longest path so sources sit left of what they feed", () => {
    const st = ent("sourcetype", "st");
    const idx = ent("index", "idx");
    const search = ent("savedSearch", "s");
    const board = ent("dashboard", "b");
    const cat = new Catalog({
      ...bundle,
      entities: [st, idx, search, board],
      edges: [E(st, "feeds", idx), E(search, "reads", idx), E(board, "reads", idx), E(board, "reads", search)],
    });
    const levels = Object.fromEntries(lineageGraph(cat, board.id, 3, 0).nodes.map((n) => [n.entity.name, n.level]));
    expect(levels).toEqual({ b: 0, s: -1, idx: -2, st: -3 });
  });
});

describe("dependents (Used by)", () => {
  it("counts what reach() lists, without listing it", () => {
    const demo = new Catalog(demoBundle());
    for (const e of demo.bundle.entities.slice(0, 400)) {
      const all = reach(demo, e.id, "down");
      const d = dependents(demo, e.id);
      expect(d.capped).toBe(false);
      expect(d.total).toBe(all.length);
      expect(d.direct.map((x) => x.id).sort()).toEqual(all.filter((r) => r.depth === 1).map((r) => r.entity.id).sort());
    }
  });
  it("stops counting past the cap, but always lists every direct user", () => {
    const d = dependents(c, input.id, 2);
    expect(d.direct.map((e) => e.name)).toEqual(["web"]);
    expect(d).toMatchObject({ total: 3, capped: true }); // web, then rollup and ... stops at 2 more
    expect(dependents(c, input.id).total).toBe(reach(c, input.id, "down").length);
  });
});

describe("reach order", () => {
  // The order reach() always had: a breadth-first walk sorted by hops, type and name
  // (with the same sourcetype narrowing).
  const reference = (cat: Catalog, id: string, direction: "up" | "down") => {
    const g = direction === "down" ? flow(cat).down : flow(cat).up;
    const allow = narrowing(cat, id, direction);
    const seen = new Map<string, { depth: number; via?: string }>([[id, { depth: 0 }]]);
    let frontier = [id];
    for (let d = 1; d <= 20 && frontier.length; d++) {
      const next: string[] = [];
      for (const n of frontier) for (const e of g.get(n) ?? []) {
        const m = direction === "down" ? e.to : e.from;
        if (!seen.has(m) && (!allow || allow(n, m))) { seen.set(m, { depth: d, via: n === id ? undefined : n }); next.push(m); }
      }
      frontier = next;
    }
    seen.delete(id);
    return [...seen].filter(([n]) => cat.byId.get(n))
      .map(([n, s]) => ({ id: n, depth: s.depth, via: s.via && cat.byId.get(s.via) ? s.via : undefined }))
      .sort((a, b) => a.depth - b.depth || cat.byId.get(a.id)!.type.localeCompare(cat.byId.get(b.id)!.type) || cat.byId.get(a.id)!.name.localeCompare(cat.byId.get(b.id)!.name));
  };
  it("lists by hops, then type, then name, as before", () => {
    const demo = new Catalog(demoBundle());
    for (const e of demo.bundle.entities.slice(0, 300)) {
      for (const dir of ["down", "up"] as const) {
        const got = reach(demo, e.id, dir).map((r) => ({ id: r.entity.id, depth: r.depth, via: r.via?.id }));
        const want = reference(demo, e.id, dir);
        expect(got.map((r) => r.id).sort()).toEqual(want.map((r) => r.id).sort());
        // Same sort keys position by position (ties may be met in another order).
        const key = (r: { id: string; depth: number }) => `${r.depth}|${demo.byId.get(r.id)!.type}|${demo.byId.get(r.id)!.name}`;
        expect(got.map(key)).toEqual(want.map(key));
        expect(new Map(got.map((r) => [r.id, r.via]))).toEqual(new Map(want.map((r) => [r.id, r.via])));
      }
    }
  });
});

describe("the first few reached (lists that show a few of many)", () => {
  it("are the start of the whole list, whatever was sorted before", () => {
    const demo = new Catalog(demoBundle());
    for (const e of demo.bundle.entities.slice(0, 200)) {
      for (const n of [1, 3, 12]) {
        const fresh = new Catalog(demo.bundle); // nothing sorted yet
        const few = reachFirst(reachGroups(fresh, e.id, "down").groups, n).map((r) => r.entity.id);
        expect(few).toEqual(reach(demo, e.id, "down").slice(0, n).map((r) => r.entity.id));
      }
    }
  });
  it("picks a few of a large group as a stable sort would (equal names keep their order)", () => {
    const names = Array.from({ length: 400 }, (_, i) => `h${(i * 37) % 50}`); // many equal names
    const hosts = names.map((name, i) => ({ id: `s:host:${i}`, type: "host", name, product: "splunk", instance: "s" }) as unknown as Entity);
    const idx = { id: "s:index:x", type: "index", name: "x", product: "splunk", instance: "s" } as unknown as Entity;
    const big = new Catalog({
      schemaVersion: "0.2.0", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
      entities: [idx, ...hosts], edges: hosts.map((h) => ({ from: h.id, to: idx.id, type: "feeds" })),
    } as unknown as CatalogBundle);
    const groups = reachGroups(big, idx.id, "up").groups;
    expect(groups.map((g) => [g.depth, g.type, g.items.length])).toEqual([[1, "host", 400]]);
    const few = reachFirst(groups, 12).map((r) => r.entity.id);
    expect(groups[0].sorted).toBe(false); // picked out, not sorted
    const whole = [...hosts].sort((a, b) => a.name.localeCompare(b.name)).map((h) => h.id);
    expect(few).toEqual(whole.slice(0, 12));
    expect(reach(big, idx.id, "up").map((r) => r.entity.id)).toEqual(whole);
    expect(reachFirst(groups, 12).map((r) => r.entity.id)).toEqual(whole.slice(0, 12)); // and once sorted
  });
});

describe("reach cache", () => {
  it("gives the same list again, and keeps only the last few", () => {
    const fresh = new Catalog(bundle);
    const first = reach(fresh, index.id, "down");
    expect(reach(fresh, index.id, "down")).toBe(first);
    expect(reach(fresh, index.id, "up")).not.toBe(first);
    for (const e of bundle.entities) reach(fresh, e.id, "up");
    expect(reach(fresh, index.id, "down")).not.toBe(first); // pushed out by nine others
    expect(reach(fresh, index.id, "down")).toEqual(first);
  });
});

describe("reliers (Used by without data flow)", () => {
  it("finds the roles importing a role, the users holding it and the searches reading a field", () => {
    const power = ent("role", "power"), user = ent("role", "user"), alice = ent("user", "alice");
    const field = ent("field", "EventCode"), det = ent("savedSearch", "det");
    const k = new Catalog({ ...bundle, entities: [power, user, alice, field, det], edges: [
      E(power, "inherits", user), E(alice, "memberOf", user), E(det, "readsField", field), E(power, "grantsAccess", index),
    ] });
    expect(dependents(k, user.id).total).toBe(0);
    expect(reliers(k, user.id).map((r) => `${r.type}:${r.entity.name}`).sort()).toEqual(["inherits:power", "memberOf:alice"]);
    expect(reliers(k, field.id).map((r) => r.entity.name)).toEqual(["det"]);
    expect(reliers(k, power.id)).toEqual([]);
  });
});

describe("narrowing by sourcetype through an index", () => {
  const idx = ent("index", "shared");
  const inA = ent("input", "monitor:///a.log"), inB = ent("input", "monitor:///b.log");
  const stA = ent("sourcetype", "a"), stB = ent("sourcetype", "b");
  const srcA = ent("source", "/a.log");
  const host = ent("host", "web01");
  const other = ent("index", "other");
  const sA = ent("savedSearch", "reads a"), sB = ent("savedSearch", "reads b"), sAny = ent("savedSearch", "index only");
  const nc = new Catalog({
    ...bundle,
    entities: [idx, other, inA, inB, stA, stB, srcA, host, sA, sB, sAny],
    edges: [
      E(inA, "feeds", idx), E(inA, "feeds", stA), E(inA, "feeds", srcA),
      E(srcA, "feeds", idx), E(stA, "feeds", idx), E(stB, "feeds", idx),
      E(inA, "feeds", host), E(inB, "feeds", host), E(host, "feeds", idx), E(host, "feeds", stA), E(host, "feeds", stB), E(host, "feeds", other),
      E(inB, "feeds", idx), E(inB, "feeds", stB),
      E(sA, "reads", idx), E(sA, "reads", stA),
      E(sB, "reads", idx), E(sB, "reads", stB),
      E(sAny, "reads", idx),
    ],
  });
  const names = (es: Entity[]) => es.map((e) => e.name).sort();

  it("downstream of an input keeps searches of its sourcetype and searches of the index only", () => {
    expect(names(impact(nc, inA.id))).toEqual(["/a.log", "a", "index only", "reads a", "shared", "web01"]);
    expect(names(reach(nc, inA.id, "down").map((r) => r.entity))).toEqual(["/a.log", "a", "index only", "reads a", "shared", "web01"]);
    expect(names(lineageGraph(nc, inA.id, 3, 3).nodes.map((n) => n.entity))).toEqual(["/a.log", "a", "index only", "monitor:///a.log", "reads a", "shared", "web01"]);
  });

  it("upstream of a search keeps inputs, sources and sourcetypes of its sourcetype", () => {
    expect(names(upstreamOf(nc, sB.id))).toEqual(["b", "monitor:///b.log", "shared", "web01"]);
    expect(names(upstreamOf(nc, sAny.id))).toEqual(["/a.log", "a", "b", "monitor:///a.log", "monitor:///b.log", "shared", "web01"]);
  });

  it("from an input through its host, only to the indexes the input writes to", () => {
    expect(names(impact(nc, inA.id))).not.toContain("other");
    expect(names(impact(nc, host.id))).toContain("other");
  });

  it("an index itself is not narrowed", () => {
    expect(names(impact(nc, idx.id))).toEqual(["index only", "reads a", "reads b"]);
  });
});

describe("narrowing by source", () => {
  const idx = ent("index", "logs");
  const inA = ent("input", "monitor:///a.log"), inB = ent("input", "monitor:///b.log");
  const srcA = ent("source", "/a.log"), srcB = ent("source", "/b.log");
  const byA = ent("savedSearch", "source a"), any = ent("savedSearch", "index only");
  // Sourcetype set by props, not the input: known only from the streams part.
  const seen = { ...ent("source", "/c.log"), properties: { observed: { sourcetypes: ["c"] } } };
  const stC = ent("sourcetype", "c"), stD = ent("sourcetype", "d");
  const readsD = ent("savedSearch", "reads d");
  const nc = new Catalog({
    ...bundle,
    entities: [idx, inA, inB, srcA, srcB, byA, any, seen, stC, stD, readsD],
    edges: [
      E(inA, "feeds", idx), E(inA, "feeds", srcA), E(srcA, "feeds", idx),
      E(inB, "feeds", idx), E(inB, "feeds", srcB), E(srcB, "feeds", idx),
      E(seen, "feeds", idx),
      E(byA, "reads", idx), E(byA, "reads", srcA),
      E(any, "reads", idx),
      E(readsD, "reads", idx), E(readsD, "reads", stD),
    ],
  });
  const names = (es: Entity[]) => es.map((e) => e.name).sort();

  it("downstream of an input keeps searches of its file and of the index only", () => {
    expect(names(impact(nc, inB.id))).toEqual(["/b.log", "index only", "logs", "reads d"]);
    expect(names(impact(nc, inA.id))).toContain("source a");
  });

  it("upstream of a search on a source keeps that file and its input", () => {
    expect(names(upstreamOf(nc, byA.id))).toEqual(["/a.log", "logs", "monitor:///a.log"]);
  });

  it("a search on a source reads the sourcetypes the source carries", () => {
    const byC = ent("savedSearch", "source c");
    const hostD = ent("host", "h");
    const c2 = new Catalog({
      ...nc.bundle,
      entities: [...nc.bundle.entities, byC, hostD],
      edges: [...nc.bundle.edges, E(byC, "reads", idx), E(byC, "reads", seen), E(stD, "feeds", idx), E(hostD, "feeds", idx), E(hostD, "feeds", stD)],
    });
    const up = names(upstreamOf(c2, byC.id));
    expect(up).toContain("/c.log");
    expect(up).not.toContain("d"); // a sourcetype the file does not carry
    expect(up).not.toContain("h"); // a host that sends only that sourcetype
  });

  it("a source's observed sourcetypes narrow like an input's", () => {
    expect(names(impact(nc, seen.id))).not.toContain("reads d");
    expect(names(upstreamOf(nc, readsD.id))).not.toContain("/c.log");
  });
});
