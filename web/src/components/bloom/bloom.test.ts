import { describe, expect, it } from "vitest";
import { clusterOf } from "./clusters";
import { filterView } from "./filterView";
import { crosses, nearestInDirection } from "./geometry";
import { placeLabels } from "./placeLabels";

const L = (a: string, b: string, kind = "reads") => ({ a, b, kinds: [kind] });

describe("filterView", () => {
  // host → index → five searches; one search also → lookup
  const links = [L("host", "index", "feeds"), ...["s1", "s2", "s3", "s4", "s5"].map((s) => L(s, "index")), L("s1", "lookup", "uses")];
  const ids = new Set(["host", "index", "s1", "s2", "s3", "s4", "s5", "lookup"]);

  it("keeps a hidden object that joins shown ones to the start, greyed (no islands)", () => {
    const passing = new Set([...ids].filter((i) => i !== "index"));
    const v = filterView({ links, roots: ["host"], ids, passing, hiddenKinds: new Set() });
    expect([...v.context]).toEqual(["index"]);
    expect(v.keep.size).toBe(7);
    expect(v.unreachable).toBe(0);
  });

  it("leaves out objects reached only through a hidden link type, and counts them", () => {
    const v = filterView({ links, roots: ["host"], ids, passing: ids, hiddenKinds: new Set(["reads"]) });
    expect([...v.keep].sort()).toEqual(["host", "index"]);
    expect(v.unreachable).toBe(6);
  });

  it("keeps a link while any of its kinds is shown", () => {
    const v = filterView({ links: [{ a: "s", b: "lookup", kinds: ["reads", "writes"] }], roots: ["s"], ids: new Set(["s", "lookup"]), passing: new Set(["s", "lookup"]), hiddenKinds: new Set(["reads"]) });
    expect(v.keep.has("lookup")).toBe(true);
  });

  it("prefers a path through objects that pass", () => {
    // start → a (hidden) → end, and start → b → c → end (all shown): no greyed object needed.
    const links2 = [L("start", "a"), L("a", "end"), L("start", "b"), L("b", "c"), L("c", "end")];
    const ids2 = new Set(["start", "a", "b", "c", "end"]);
    const v = filterView({ links: links2, roots: ["start"], ids: ids2, passing: new Set(["start", "b", "c", "end"]), hiddenKinds: new Set() });
    expect(v.context.size).toBe(0);
    expect([...v.keep].sort()).toEqual(["b", "c", "end", "start"]);
  });
});

describe("placeLabels", () => {
  it("puts a label beside its object, and moves it when the right is taken", () => {
    const lone = placeLabels([{ id: "a", x: 0, y: 0, r: 10, width: 50, weight: 1 }], []);
    expect(lone.get("a")).toEqual({ x: 14, y: 4, anchor: "start", off: false });
    const crowded = placeLabels([
      { id: "a", x: 0, y: 0, r: 10, width: 50, weight: 2 },
      { id: "b", x: 40, y: 0, r: 10, width: 50, weight: 1, labelled: false },
    ], []);
    expect(crowded.get("a")!.anchor).toBe("end");
  });

  it("never overlaps two shown labels; hides what has no room, except the kept one", () => {
    const items = Array.from({ length: 40 }, (_, i) => ({ id: `n${i}`, x: (i % 8) * 30, y: Math.floor(i / 8) * 20, r: 6, width: 60, weight: i, keep: i === 0 }));
    const out = placeLabels(items, []);
    expect(out.get("n0")!.off).toBe(false);
    const boxes = [...out].filter(([, p]) => !p.off).map(([id, p]) => {
      const n = items.find((x) => x.id === id)!; const left = p.anchor === "start" ? n.x + p.x : p.anchor === "end" ? n.x + p.x - 60 : n.x - 30;
      return [left, n.y + p.y - 9, left + 60, n.y + p.y + 4];
    });
    const hit = (a: number[], b: number[]) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
    // Only the kept label may overlap (it is never hidden).
    let overlapsOthers = 0;
    for (let i = 1; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) if (hit(boxes[i], boxes[j])) overlapsOthers++;
    expect(overlapsOthers).toBe(0);
    expect([...out.values()].some((p) => p.off)).toBe(true);
  });
});

describe("geometry", () => {
  it("knows when a line crosses a box", () => {
    expect(crosses([0, 0, 10, 10], -5, 5, 15, 5)).toBe(true);
    expect(crosses([0, 0, 10, 10], -5, 20, 15, 20)).toBe(false);
  });
  it("moves to the nearest object that way, linked ones first", () => {
    const from = { id: "a", x: 0, y: 0 };
    const others = [{ id: "r1", x: 50, y: 0 }, { id: "r2", x: 70, y: 5 }, { id: "up", x: 0, y: -40 }];
    expect(nearestInDirection(from, others, "ArrowRight", new Set())).toBe("r1");
    expect(nearestInDirection(from, others, "ArrowRight", new Set(["r2"]))).toBe("r2");
    expect(nearestInDirection(from, others, "ArrowUp", new Set())).toBe("up");
    expect(nearestInDirection(from, others, "ArrowLeft", new Set())).toBeUndefined();
  });
});

describe("clusterOf", () => {
  const items = [
    ...Array.from({ length: 120 }, (_, i) => ({ id: `d${i}`, stage: "use", type: "dashboard" })),
    ...Array.from({ length: 60 }, (_, i) => ({ id: `s${i}`, stage: "use", type: "savedSearch" })),
    ...Array.from({ length: 3 }, (_, i) => ({ id: `r${i}`, stage: "access", type: "role" })),
    { id: "start", stage: "data", type: "index", keep: true },
  ];
  it("clusters the largest groups until the graph is under the limit, keeping what matters", () => {
    const c = clusterOf(items, new Set());
    expect(new Set(c.values())).toEqual(new Set(["use|dashboard"]));
    expect(c.has("start")).toBe(false);
    expect(items.length - c.size + 1).toBeLessThanOrEqual(150);
  });
  it("leaves small graphs, small groups and open clusters alone", () => {
    expect(clusterOf(items.slice(0, 100), new Set()).size).toBe(0);
    const c = clusterOf(items, new Set(["use|dashboard"]));
    expect([...new Set(c.values())]).toEqual(["use|savedSearch"]);
    expect(c.has("r0")).toBe(false);
  });
});
