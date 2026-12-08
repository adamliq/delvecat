import { describe, expect, it } from "vitest";
import { sortRows } from "./DataTable";

const col = { label: "v", value: (r: { v?: string | number }) => r.v };
const order = (rows: { v?: string | number; k: number }[], dir: "ascending" | "descending") => sortRows(rows, col, dir).map((r) => r.k);

describe("sortRows", () => {
  it("orders text as the collator does: numbers within text, case ignored, ties in their order, empty last", () => {
    const rows = [{ v: "web10", k: 0 }, { v: "Web2", k: 1 }, { v: "", k: 2 }, { v: "web2", k: 3 }, { v: "app", k: 4 }, { k: 5 }, { v: "web10", k: 6 }];
    expect(order(rows, "ascending")).toEqual([4, 1, 3, 0, 6, 2, 5]);
    expect(order(rows, "descending")).toEqual([0, 6, 1, 3, 4, 2, 5]);
  });
  it("orders numbers by value", () => {
    expect(order([{ v: 10, k: 0 }, { v: 9, k: 1 }, { k: 2 }, { v: 100, k: 3 }], "ascending")).toEqual([1, 0, 3, 2]);
  });
  it("gives the same order as comparing every pair, on many repeated values", () => {
    const rows = Array.from({ length: 3000 }, (_, k) => ({ v: k % 7 ? `user${(k * 7919) % 250}` : k % 2 ? `User${k % 250}` : "", k }));
    const c = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
    const want = [...rows].sort((a, b) => (!a.v !== !b.v ? (a.v ? -1 : 1) : c.compare(a.v, b.v) || a.k - b.k)).map((r) => r.k);
    expect(order(rows, "ascending")).toEqual(want);
  });
});
