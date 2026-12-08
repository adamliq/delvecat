import { describe, expect, it } from "vitest";
import { inOrder, sortedBy } from "./order";

describe("sortedBy", () => {
  it("gives the order of sorting with inOrder, ties in their order", () => {
    const names = Array.from({ length: 5000 }, (_, i) => ({ n: ["web", "Web", "app10", "app9", "_internal", "zeta", "Émile", "emile"][(i * 7) % 8] + (i % 13), i }));
    const want = [...names].sort((a, b) => inOrder(a.n, b.n) || a.i - b.i).map((x) => x.i);
    expect(sortedBy(names, (x) => x.n).map((x) => x.i)).toEqual(want);
  });
  it("leaves the list as it was", () => {
    const list = ["b", "a"];
    expect(sortedBy(list, (x) => x)).toEqual(["a", "b"]);
    expect(list).toEqual(["b", "a"]);
  });
});
