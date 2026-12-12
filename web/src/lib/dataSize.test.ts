import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { findInTree, findNode, isoTime, matchesIn, fullStep, mbText, partsOf, sizeTree, squarify, stackedSeries, sumSeries, summarize } from "./dataSize";

const ent = (id: string, properties: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties } as unknown as Entity;
};
const ix = (stack: string, name: string, disk: number, cap: number, daily: number) => ent(`${stack}:index:${name}`, {
  maxTotalDataSizeMB: cap, frozenTimePeriodInSecs: 86400 * 90,
  observed: { currentDBSizeMB: disk, totalEventCount: daily * 10, licenseMBPerDay: disk / 10, dailyEvents: { start: "2026-11-24", counts: Array(7).fill(daily) },
    earliestEvent: "2026-11-20T00:00:00+0000", latestEvent: "2026-11-30T00:00:00+0000" },
});
const st = (stack: string, name: string, byIndex: Record<string, number>) => ent(`${stack}:sourcetype:${name}`, { observed: { eventsByIndex: byIndex } });
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-30T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "Stack A", kind: "splunkEnterprise" }, { id: "b", name: "Stack B", kind: "splunkEnterprise" }],
  entities: [
    ix("a", "web", 900, 1000, 300), ix("a", "os", 100, 500000, 100), ix("a", "_internal", 50, 500000, 1000), ix("b", "fw", 300, 400, 50),
    st("a", "access", { web: 200 }), st("a", "error", { web: 100 }),
  ],
  edges: [
    { from: "a:sourcetype:access", to: "a:index:web", type: "feeds" },
    { from: "a:sourcetype:error", to: "a:index:web", type: "feeds" },
  ],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);

describe("data size", () => {
  it("stacks, then indexes, then sourcetypes split by their share of events", () => {
    const root = sizeTree(catalog, "disk");
    expect(root.children!.map((c) => [c.name, c.value])).toEqual([["Stack A", 1000], ["Stack B", 300]]);
    const web = findNode(root, "a:index:web")!.at(-1)!;
    expect(web.children!.map((c) => [c.name, Math.round(c.value), c.estimated])).toEqual([["access", 600, true], ["error", 300, true]]);
    expect(web.index!.full).toBe(0.9);
    expect(fullStep(web.index)).toBe(4);
    // 900 MB over 10 days, 100 MB left of the cap: about 1.1 days.
    expect(web.index!.fullInDays).toBeCloseTo(1.11, 1);
  });

  it("leaves internal indexes out unless asked, and measures by events", () => {
    const names = (r: ReturnType<typeof sizeTree>) => r.children!.flatMap((s) => s.children!.map((c) => c.name));
    expect(names(sizeTree(catalog, "disk"))).not.toContain("_internal");
    expect(names(sizeTree(catalog, "daily", { internal: true }))[0]).toBe("_internal");
  });

  it("folds the smallest into one node that can be opened", () => {
    const root = sizeTree(catalog, "disk", { internal: true });
    const a = root.children![0];
    const parts = partsOf(a, 2);
    expect(parts.map((p) => p.kind)).toEqual(["index", "other"]);
    expect(findNode(root, parts[1].id, 2)?.map((n) => n.name)).toEqual(["Everything", "Stack A", "2 smaller"]);
  });

  it("tiles fill the area in proportion", () => {
    const tiles = squarify(sizeTree(catalog, "disk").children!, 0, 0, 130, 100);
    expect(tiles.reduce((t, x) => t + x.w * x.h, 0)).toBeCloseTo(13000);
    expect(tiles[0].w * tiles[0].h).toBeCloseTo(10000);
    expect(mbText(0.465)).toBe("476 KB");
    expect(mbText(2048)).toBe("2.0 GB");
    // Zero is zero, not the smallest unit.
    expect(mbText(0)).toBe("0 MB");
    expect(mbText(0.0001)).toBe("1 KB");
  });

  it("adds daily series on their days, and stacks the largest parts with the rest", () => {
    expect(sumSeries([{ start: "2026-11-01", counts: [1, 2] }, { start: "2026-11-02", counts: [10, 20] }])).toEqual({ start: "2026-11-01", counts: [1, 12, 20] });
    const a = sizeTree(catalog, "disk").children![0];
    const st = stackedSeries(a.children!, 1)!;
    expect(st.series.map((x) => x.name)).toEqual(["web", "Everything else"]);
    expect(st.series[0].counts[0]).toBe(300);
  });

  it("totals, nearly full, unread and retention cut short", () => {
    const sum = summarize(sizeTree(catalog, "disk", { keepEmpty: true }));
    expect(sum.diskMB).toBe(1300);
    expect(sum.nearlyFull.map((n) => n.name)).toEqual(["web"]);
    // web: 90% full, holds 10 days of 90: the cap cuts it short.
    expect(sum.cutShort.map((c) => [c.node.name, Math.round(c.heldDays), c.retentionDays])).toEqual([["web", 10, 90]]);
    expect(sum.unread.map((n) => n.name).sort()).toEqual(["fw", "os", "web"]);
  });
});

describe("data size at scale", () => {
  const many = Array.from({ length: 3000 }, (_, i) => ix("a", `ix${String(i).padStart(4, "0")}`, 1 + (i % 97), 500000, 10 + i));
  const big = new Catalog({ ...bundle, entities: [...many] } as unknown as CatalogBundle);
  it("finds the best few matches, and paths through many smaller groups", () => {
    const root = sizeTree(big, "disk");
    expect(findInTree(root, "ix0042", 8).map((n) => n.name)).toEqual(["ix0042"]);
    expect(findInTree(root, "ix", 5)).toHaveLength(5);
    // The smallest index sits under a chain of "smaller" nodes.
    const last = root.children![root.children!.length - 1];
    const path = findNode(root, last.id)!;
    expect(path.at(-1)).toBe(last);
    expect(path.filter((n) => n.kind === "other").length).toBeGreaterThan(50);
    // Parts are the same objects each time.
    expect(partsOf(root)).toBe(partsOf(root));
  });

  it("reads Splunk's times by hand, and finds sourcetypes through their index", () => {
    for (const t of ["2026-11-06T01:50:20+0000", "2026-11-06T01:50:20Z", "2026-11-06T03:50:20+02:00", "2026-11-05T20:50:20-0500"]) {
      expect(isoTime(t)).toBe(Date.parse("2026-11-06T01:50:20Z"));
    }
    const root = sizeTree(catalog, "disk");
    expect(findNode(root, "a:index:web>a:sourcetype:access")?.map((n) => n.name)).toEqual(["Everything", "Stack A", "web", "access"]);
    expect([...matchesIn(root, "acc")].sort()).toEqual(["a:index:web", "a:index:web>a:sourcetype:access", "root", "stack:a"]);
  });
});

describe("stacks that search one indexer cluster", () => {
  it("count an index both see once in the totals", () => {
    const peer = (stack: string, name: string) => ent(`${stack}:splunkServer:${name}`, { clusterLabel: "idx", roles: ["search_peer"] });
    const shared = new Catalog({ ...bundle, entities: [
      ix("a", "firewall", 1000, 5000, 10), ix("b", "firewall", 1000, 5000, 10), ix("b", "local", 100, 5000, 10),
      peer("a", "idx01"), peer("b", "idx01"),
    ], edges: [] } as unknown as CatalogBundle);
    const sum = summarize(sizeTree(shared, "disk", { keepEmpty: true }));
    expect(sum.diskMB).toBe(1100);
    expect(sum.indexes).toBe(2);
    expect(sum.sharedCopies).toBe(1);
    // Without a shared cluster, two stacks' namesakes are two indexes.
    expect(summarize(sizeTree(catalog, "disk", { keepEmpty: true })).sharedCopies).toBe(0);
  });
});
