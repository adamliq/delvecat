import { describe, expect, it } from "vitest";
import { Catalog } from "./catalog";
import { buildChanges, combineChanges } from "./changes";
import { demoBundle } from "./demoCatalog.testutil";
import { platformChanges } from "./platformChanges";
import { removedMark, schemaChanges } from "./schemaChanges";

// The demo catalog (make demo) shows Changes' Platform and Schemas tabs with something in them.
describe("demo catalog changes", () => {
  const cat = new Catalog(demoBundle());
  const range = combineChanges(buildChanges(cat), 0, 1)!;
  it("has version moves, servers by role, a new and a gone forwarder, and server class moves", () => {
    const p = platformChanges(cat, range);
    expect(p.versionMoves[0]).toMatchObject({ from: "9.2.1", to: "9.4.17" });
    expect(p.versionMoves[0].items.length).toBeGreaterThanOrEqual(3);
    expect(p.servers.some((g) => g.role === "Indexer" && g.removed.length > 0)).toBe(true);
    expect(p.roleChanges.some((c) => c.gained.includes("Cluster peer"))).toBe(true);
    expect(p.fleet.added.length).toBeGreaterThan(0);
    expect(p.fleet.removed.length).toBeGreaterThan(0);
    expect(p.serverClasses.some((c) => c.joined.length > 0)).toBe(true);
  });
  it("has removed fields searches still read, a sample-only removal, a type change and a sensitive spread", () => {
    const s = schemaChanges(cat, range);
    expect(s.removed.some((c) => removedMark(c).startsWith("breaks"))).toBe(true);
    expect(s.removed.some((c) => removedMark(c) === "not seen in this sample")).toBe(true);
    expect(s.typed.some((c) => c.field === "bytes")).toBe(true);
    expect(s.added.some((c) => c.spread)).toBe(true);
  });
});
