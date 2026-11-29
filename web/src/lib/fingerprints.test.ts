import { describe, expect, it } from "vitest";
import { scopedBundle } from "./CatalogContext";
import { acrossKey, compareStacks, describe as say, differingParts, onOtherStacks, sameness } from "./fingerprints";
import { fp, stacksBundle } from "./stacksCatalog.testutil";

const search = { search: "s", alert: "a", display: "d" };
const byId = (id: string) => stacksBundle.entities.find((e) => e.id === id)!;

describe("the same object on several stacks, by fingerprint", () => {
  it("names an object the same on every stack", () => {
    expect(acrossKey(byId("dr:savedSearch:search/Errors"))).toBe("savedSearch:search/Errors");
    expect(sameness(fp("x"), fp("x"))).toBe("same");
    expect(sameness(fp("x"), fp("y"))).toBe("different");
    expect(sameness(fp("x"), undefined)).toBe("unknown");
    expect(sameness(fp("x"), { v: 2, all: "x" })).toBe("unknown"); // other rules: not compared
    expect(differingParts(fp("s1", search), fp("s2", { ...search, display: "d2", alert: "a2" }))).toEqual(["alert", "display"]);
  });

  it("says how each other stack's copy compares, and where it is missing", () => {
    const others = onOtherStacks(stacksBundle, byId("prod:savedSearch:search/Errors"));
    expect(others.map((o) => [o.name, o.entity ? o.state : "missing"])).toEqual([["DR", "different"], ["Dev", "missing"]]);
    expect(say(others[0])).toBe("Settings differ: alert, display; enabled on one only; sharing or roles differ");
    expect(onOtherStacks(stacksBundle, byId("prod:macro:search/m1")).map((o) => say(o))).toEqual(["Same settings", "Settings differ"]);
    // Not a knowledge object compared by its settings: nothing to say.
    expect(onOtherStacks(stacksBundle, byId("prod:index:main"))).toEqual([]);
  });

  it("compares with the other stacks also while one stack is chosen", () => {
    const prod = scopedBundle(stacksBundle, "prod");
    expect(prod.entities.some((e) => e.instance === "dr")).toBe(false);
    expect(onOtherStacks(prod, byId("prod:macro:search/m1")).map((o) => o.state)).toEqual(["same", "different"]);
  });

  it("lists two stacks' knowledge objects: the same, different, or on one only", () => {
    const rows = compareStacks(stacksBundle, "prod", "dr");
    expect(rows.map((r) => [r.key, r.state])).toEqual([
      ["dashboard:search/Overview", "onlyA"],
      ["eventtype:search/web", "onlyB"],
      ["macro:search/m1", "same"],
      ["savedSearch:search/Errors", "different"],
      ["transform:search/t1", "unknown"],
    ]);
    const errors = rows.find((r) => r.type === "savedSearch")!;
    expect([errors.parts, errors.enabledDiffers, errors.permissionsDiffer]).toEqual([["alert", "display"], true, true]);
  });
});
