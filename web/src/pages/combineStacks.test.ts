import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { combineStacks } from "./SearchPage";

const e = (instance: string, name: string, type = "savedSearch", app = "search") =>
  ({ id: `${instance}:${type}:${app}/${name}`, type, name, app, instance, product: "splunk" }) as Entity;

describe("one row per object across stacks", () => {
  it("lists the same type, app and name from other stacks on the first one's row, in result order", () => {
    const rows = combineStacks([e("a", "Risk"), e("a", "Other"), e("b", "risk"), e("c", "Risk"), e("b", "Risk", "macro")]);
    expect(rows.map((r) => [r.entity.id, r.also.map((o) => o.instance)])).toEqual([
      ["a:savedSearch:search/Risk", ["b", "c"]],
      ["a:savedSearch:search/Other", []],
      ["b:macro:search/Risk", []],
    ]);
  });
  it("keeps apart objects of other apps, and two of one name in one stack", () => {
    const rows = combineStacks([e("a", "X"), e("b", "X", "savedSearch", "other"), e("a", "X")]);
    expect(rows).toHaveLength(3);
  });
});
