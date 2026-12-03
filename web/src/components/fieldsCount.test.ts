import { describe, expect, it } from "vitest";
import { Catalog } from "../lib/catalog";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { fieldsCount, fieldsTable } from "./FieldsTab";

describe("the Fields tab's count", () => {
  it("is the number of rows its table has, for every object of the demo catalog", () => {
    const demo = new Catalog(demoBundle());
    let withFields = 0;
    for (const e of demo.entities) {
      const n = fieldsCount(demo, e);
      expect(n, e.id).toBe(fieldsTable(demo, e)?.rows.length ?? 0);
      if (n) withFields++;
    }
    expect(withFields).toBeGreaterThan(0);
  });
});
