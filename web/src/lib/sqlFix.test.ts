import { describe, expect, it } from "vitest";
import { replaceName } from "./sqlFix";

describe("replaceName", () => {
  it("skips the name inside strings, quoted names and comments", () => {
    expect(replaceName("SELECT nme FROM entities WHERE type = 'nme' -- nme\n", "nme", "name"))
      .toBe("SELECT name FROM entities WHERE type = 'nme' -- nme\n");
    expect(replaceName(`SELECT 'nme', "nme", nme FROM entities`, "nme", "name"))
      .toBe(`SELECT 'nme', "nme", name FROM entities`);
  });
  it("replaces the occurrence at the reported line and column", () => {
    const sql = "SELECT nme\nFROM entities\nWHERE nme = 'x'";
    expect(replaceName(sql, "nme", "name", 3, 7)).toBe("SELECT nme\nFROM entities\nWHERE name = 'x'");
  });
  it("falls back to the first bare word when the position points elsewhere", () => {
    expect(replaceName("SELECT 'nme', nme FROM t", "nme", "name", 1, 9)).toBe("SELECT 'nme', name FROM t");
  });
  it("matches whole words only, in any case, and leaves a query without one alone", () => {
    expect(replaceName("SELECT names, NME FROM t", "nme", "name")).toBe("SELECT names, name FROM t");
    expect(replaceName("SELECT 'nme' FROM t", "nme", "name")).toBe("SELECT 'nme' FROM t");
  });
});
