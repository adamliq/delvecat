import { describe, expect, it } from "vitest";
import type { Entity, EntityType } from "../generated/catalog";
import { propertyStats } from "./propertyStats";
import type { PropertyDef } from "./structured";

const ent = (instance: string, type: EntityType, name: string, properties: Record<string, unknown>, missing?: string[]): Entity =>
  ({ id: `${instance}:${type}:${name}`, type, name, product: "splunk", instance, annotations: { properties, ...(missing ? { missingProperties: missing } : {}) } } as Entity);

const DAY = 86400000;
const t0 = Date.parse("2026-01-01T00:00:00Z");

describe("structured property stats", () => {
  const tier = { id: "tier", type: "string", appliesTo: ["index"], required: true } as PropertyDef;
  const tags = { id: "tags", type: "string", cardinality: "multiple", showInFilters: true } as PropertyDef;
  const reviewed = { id: "reviewed", type: "date" } as PropertyDef;
  const entities = [
    ent("a", "index", "x", { tier: "gold", tags: ["pci", "pci", "sox"], reviewed: "2024-06-01" }),
    ent("a", "index", "y", { tier: "gold", reviewed: "2025-12-01" }),
    ent("b", "index", "z", {}, ["tier"]),
    ent("b", "lookup", "l", { tier: "silver", reviewed: "2025-02-01" }),
  ];
  // Stack b measured a year later than stack a.
  const now = (e: Entity) => (e.instance === "a" ? t0 : t0 + 365 * DAY);
  const stats = propertyStats(entities, [tier, tags, reviewed], now);

  it("counts coverage and objects per value in one pass", () => {
    const s = stats.get("tier")!;
    expect([s.applicable, s.filled, s.missing]).toEqual([3, 2, 1]);
    expect([...s.counts]).toEqual([["gold", 2], ["silver", 1]]);
    expect(s.holders.get("gold")!.map((e) => e.name)).toEqual(["x", "y"]);
    // A value repeated on one object counts it once; search filters keep no holder lists.
    expect([...stats.get("tags")!.counts]).toEqual([["pci", 1], ["sox", 1]]);
    expect(stats.get("tags")!.holders.size).toBe(0);
  });

  it("judges overdue dates by each object's own stack time", () => {
    const s = stats.get("reviewed")!;
    // x (stack a): 2024-06-01 is over a year before 2026-01-01; l (stack b, measured 2027): 2025-02-01 is too.
    expect(s.overdue).toBe(2);
    expect([...s.overdueValues].sort()).toEqual(["2024-06-01", "2025-02-01"]);
  });
});
