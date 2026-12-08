import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { findingsByName, findingsLater } from "./healthView";

const names = ["web", "Web", "app10", "app9", "_internal", "zeta", "Émile", "emile"];
const entities = Array.from({ length: 12000 }, (_, i): Entity => ({
  id: `s:savedSearch:x${i}`, type: "savedSearch", instance: "s", product: "splunk", name: `${names[(i * 7) % 8]}${i % 37}`,
  health: { status: i % 3 ? "warning" : "critical", checks: [{ check: i % 2 ? "neverRun" : "brokenRef", status: i % 3 ? "warning" : "critical", message: "m" }] },
} as unknown as Entity));
const bundle = { schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" }, instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }], entities, edges: [] } as unknown as CatalogBundle;

describe("findings worked out a slice at a time", () => {
  it("are the same list, in the same order, as worked out at once", async () => {
    const want = findingsByName(new Catalog(bundle)).map((x) => `${x.entity.id}|${x.check}`);
    const later = new Catalog(bundle);
    await findingsLater(later);
    expect(findingsByName(later).map((x) => `${x.entity.id}|${x.check}`)).toEqual(want);
  });
});
