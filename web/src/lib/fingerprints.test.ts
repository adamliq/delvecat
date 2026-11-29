import { describe, expect, it } from "vitest";
import { scopedBundle } from "./CatalogContext";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { acrossKey, compareStacks, hasFingerprints, describe as say, differingParts, onOtherStacks, sameness, splunkStacks, withChoice } from "./fingerprints";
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

  it("lists objects only on a stack built before fingerprints as on one only, like the other's", () => {
    const ko = (instance: string, rest: string, extra: Partial<Entity> = {}) =>
      ({ id: `${instance}:macro:${rest}`, type: "macro", name: rest.split("/").pop(), instance, product: "splunk", app: "search", ...extra }) as Entity;
    const bundle = {
      ...stacksBundle,
      entities: [
        ...stacksBundle.entities,
        ko("prod", "search/new", { fingerprint: fp("n") }),
        ko("dr", "search/old"), // built before fingerprints
        ko("prod", "search/both"),
        ko("dr", "search/both"),
        { id: "dr:lookup:search/f.csv", type: "lookup", name: "f.csv", instance: "dr", product: "splunk", properties: { kind: "file" } } as unknown as Entity,
        { id: "dr:user:bob", type: "user", name: "bob", instance: "dr", product: "splunk" } as Entity,
      ],
    } as CatalogBundle;
    const rows = new Map(compareStacks(bundle, "prod", "dr").map((r) => [r.key, r.state]));
    expect(rows.get("macro:search/new")).toBe("onlyA");
    expect(rows.get("macro:search/old")).toBe("onlyB");
    expect(rows.get("macro:search/both")).toBe("unknown");
    // Not compared by settings: a lookup file's rows, people.
    expect(rows.has("lookup:search/f.csv")).toBe(false);
    expect(rows.has("user:bob")).toBe(false);
    // On an object's page too: the copy elsewhere, even without fingerprints.
    expect(onOtherStacks(bundle, bundle.entities.find((e) => e.id === "prod:macro:search/both")!).map((o) => [o.name, o.state])).toEqual([
      ["DR", "unknown"],
      ["Dev", "unknown"],
    ]);
  });

  it("compares Splunk stacks only, not SOAR or UBA", () => {
    expect(splunkStacks(stacksBundle).map((i) => i.id)).toEqual(["prod", "dr", "dev"]);
    expect(onOtherStacks(stacksBundle, byId("prod:macro:search/m1")).map((o) => o.name)).toEqual(["DR", "Dev"]);
  });

  it("tells whether two stacks have fingerprints at all", () => {
    expect(hasFingerprints(stacksBundle, ["prod", "dr"])).toBe(true);
    const bare = { ...stacksBundle, entities: stacksBundle.entities.map(({ fingerprint: _f, ...e }) => e as Entity) } as CatalogBundle;
    expect(hasFingerprints(bare, ["prod", "dr"])).toBe(false);
  });

  it("keeps the stack chosen, and the other one, in the address", () => {
    const at = (q: string, k: string, v: string) => withChoice(new URLSearchParams(q), "prod", "dr", k, v).toString();
    expect(at("", "a", "dev")).toBe("a=dev&b=dr");
    expect(at("a=prod&b=dr", "b", "dev")).toBe("a=prod&b=dev");
    expect(at("", "show", "same")).toBe("show=same&a=prod&b=dr");
    expect(at("a=prod&b=dr&type=macro", "type", "")).toBe("a=prod&b=dr");
    // A chosen as B's stack: B goes back to its default.
    expect(at("a=prod&b=dr", "a", "dr")).toBe("a=dr");
  });

  it("says nothing on object pages of a catalog built before fingerprints", () => {
    const old = { ...stacksBundle, entities: stacksBundle.entities.map((e) => ({ ...e, fingerprint: undefined })) };
    expect(onOtherStacks(old, old.entities.find((e) => e.id === "prod:macro:search/m1")!)).toEqual([]);
  });
});
