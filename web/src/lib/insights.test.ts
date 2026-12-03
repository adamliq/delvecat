import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity, EntityType } from "../generated/catalog";
import { Catalog } from "./catalog";
import { coverageBy, isVendor, mostUsed, ownerCounts, propertyDistributions, usagePercentile, usageScore } from "./insights";
import { badges } from "./overlays";

const ent = (type: EntityType, name: string, extra: Partial<Entity> = {}): Entity =>
  ({ id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra });

const vendorApp = ent("app", "Splunk_SA_CIM", { properties: { author: "Splunk" } });
const idx = (n: string, searches: number, extra: Partial<Entity> = {}) => ent("index", n, { usage: { adhocSearches: searches }, ...extra });
const entities: Entity[] = [
  vendorApp,
  ent("savedSearch", "documented", { app: "acme", description: "x", annotations: { owners: ["soc"], domain: "Security" }, usage: { runs: 4 } }),
  ent("savedSearch", "bare", { app: "acme", usage: { runs: 0 } }),
  ent("dataModel", "cim", { app: "Splunk_SA_CIM" }),
  ent("field", "st/x"), // not a documented type
  idx("a", 10, { annotations: { missingProperties: ["tier"] } }), idx("b", 5), idx("c", 1), idx("d", 0), idx("e", 0),
];
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }], entities, edges: [],
  structuredProperties: [{ id: "tier", type: "string", appliesTo: ["index"], required: true }],
};
const c = new Catalog(bundle);
const byName = (n: string) => entities.find((e) => e.name === n)!;

describe("insights", () => {
  it("measures coverage per group, leaving out vendor apps unless asked", () => {
    expect(isVendor(c, byName("cim"))).toBe(true);
    const { overall, groups } = coverageBy(c, "app", false);
    expect(overall.total).toBe(7);
    expect(overall.counts.described).toEqual([1, 7]);
    expect(overall.counts.owned).toEqual([1, 7]);
    expect(overall.counts.complete).toEqual([4, 5]); // only indexes need the required property
    expect(groups.map((g) => [g.group, g.total])).toEqual([["(no app)", 5], ["acme", 2]]);
    expect(coverageBy(c, "app", true).overall.total).toBe(8);
    expect(coverageBy(c, "domain", false).groups.map((g) => g.group)).toEqual(["(no domain)", "Security"]);
  });

  it("ranks usage and gives percentiles within a type", () => {
    expect(usageScore(byName("documented"))).toBe(4);
    expect(usageScore(byName("cim"))).toBeUndefined();
    expect(mostUsed(c, ["index"]).map((x) => [x.entity.name, x.score])).toEqual([["a", 10], ["b", 5], ["c", 1]]);
    expect(usagePercentile(c, byName("a"))).toBe(80);
    expect(usagePercentile(c, byName("d"))).toBe(0);
    expect(usagePercentile(c, byName("documented"))).toBeUndefined(); // fewer than five to compare
  });

  it("badges health, risk and sensitivity with text, not just color", () => {
    const sick = ent("index", "sick", {
      health: { status: "critical", checks: [{ check: "fresh", status: "critical", message: "no data for 3 days" }] },
      governance: { classifications: [{ name: "PII.Email", sensitive: true, how: "annotated", derived: false, columns: ["email"] }] },
    });
    const cat = new Catalog({ ...bundle, entities: [sick], edges: [] });
    expect(badges(cat, sick).map((b) => [b.kind, b.text])).toEqual([["critical", "✕"], ["sensitive", "PII"]]);
    expect(badges(cat, sick)[1].title).toBe("Sensitive: PII.Email in email");
  });

  it("counts objects per allowed value in one pass, over the same objects as the targets", () => {
    const tiered = (name: string, tier: string, extra: Partial<Entity> = {}) => ent("index", name, { annotations: { properties: { tier } }, ...extra });
    const cat = new Catalog({
      ...bundle,
      entities: [vendorApp, tiered("p1", "gold"), tiered("p2", "gold"), tiered("p3", "bronze"), tiered("v1", "gold", { app: "Splunk_SA_CIM" }), ent("field", "st/f", { annotations: { properties: { tier: "gold" } } })],
      structuredProperties: [
        { id: "tier", type: "string", allowedValues: ["gold", { value: "silver" }, "bronze"] },
        { id: "tags", type: "string", cardinality: "multiple", allowedValues: ["a"] },
      ],
    } as CatalogBundle);
    const counts = (vendor: boolean) => propertyDistributions(cat, vendor).map((d) => [d.id, d.counts.map((x) => `${x.v}=${x.n}`)]);
    // Fields are not a documented type; the vendor app's index counts only when asked.
    expect(counts(false)).toEqual([["tier", ["gold=2", "silver=0", "bronze=1"]]]);
    expect(counts(true)).toEqual([["tier", ["gold=3", "silver=0", "bronze=1"]]]);
  });

  it("ranks owners over the same objects, with how many are healthy", () => {
    const owned = (name: string, team: string, extra: Partial<Entity> = {}) => ent("index", name, { annotations: { owners: [team] }, ...extra });
    const cat = new Catalog({ ...bundle, entities: [vendorApp, owned("a", "soc"), owned("b", "soc"), owned("c", "net"), owned("d", "net", { app: "Splunk_SA_CIM" })], edges: [] });
    expect(ownerCounts(cat, false, (e) => e.name !== "b")).toEqual([["soc", { n: 2, healthy: 1 }], ["net", { n: 1, healthy: 1 }]]);
    expect(ownerCounts(cat, true, () => true).map(([o, c]) => [o, c.n])).toEqual([["soc", 2], ["net", 2]]);
  });
});

describe("mostUsed keeps the order a full sort gives", () => {
  it("matches sorting everything, ties included", () => {
    const names = ["b", "a", "c", "a", "d", "b", "é", "e", "B"];
    const entities: Entity[] = Array.from({ length: 300 }, (_, i) => ({
      id: `i:${i % 3 ? "savedSearch" : "dashboard"}:${i}`,
      type: (i % 3 ? "savedSearch" : "dashboard") as EntityType,
      name: names[i % names.length],
      product: "splunk",
      instance: "i",
      usage: { runs: (i * 7919) % 13 },
    }));
    const c = new Catalog({ schemaVersion: "0.1.2", generatedAt: "x", generator: { name: "t", version: "0" }, instances: [], entities, edges: [] } as CatalogBundle);
    const full = entities
      .filter((e) => e.type === "savedSearch" || e.type === "dashboard")
      .map((entity) => ({ entity, score: usageScore(entity) ?? 0 }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || a.entity.name.localeCompare(b.entity.name));
    for (const limit of [1, 10, 50]) {
      expect(mostUsed(c, ["savedSearch", "dashboard"], limit).map((x) => x.entity.id)).toEqual(full.slice(0, limit).map((x) => x.entity.id));
    }
  });
});

