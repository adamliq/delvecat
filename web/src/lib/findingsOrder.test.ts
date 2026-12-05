import { describe, expect, it } from "vitest";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { sortFindings } from "./findings";
import { byName, findingsByName, items } from "./healthView";

describe("findings read once per catalog (Health and Findings share them)", () => {
  const catalog = new Catalog(demoBundle());
  const key = (x: { entity: { id: string }; check: string }) => `${x.entity.id}|${x.check}`;

  it("is every finding in name order, and the same list each time", () => {
    const fresh = byName(items(catalog.entities, catalog.bundle, new Map()));
    expect(fresh.length).toBeGreaterThan(10);
    expect(findingsByName(catalog).map(key)).toEqual(fresh.map(key));
    expect(findingsByName(catalog)).toBe(findingsByName(catalog));
  });

  it("gives Findings the order it had: grouping the named list is the full sort", () => {
    const want = sortFindings(items(catalog.entities, catalog.bundle, new Map()));
    expect(sortFindings(findingsByName(catalog), true).map(key)).toEqual(want.map(key));
  });

  it("gives one stack the list it had", () => {
    const stack = catalog.bundle.instances[0].id;
    const want = byName(items(catalog.entities.filter((e) => e.instance === stack), catalog.bundle, new Map()));
    expect(findingsByName(catalog).filter((x) => x.entity.instance === stack).map(key)).toEqual(want.map(key));
  });
});
