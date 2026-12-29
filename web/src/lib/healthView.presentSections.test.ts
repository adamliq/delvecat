import { describe, expect, it } from "vitest";
import { SECTIONS, presentSections, sectionOf } from "./healthView";

describe("presentSections", () => {
  it("lists only the areas in the list, in SECTIONS order", () => {
    const list = [{ check: "rsyslogNoStop" }, { check: "freshness" }, { check: "license" }, { check: "freshness" }, { check: "noSuchCheck" }];
    const got = presentSections(list, (x) => sectionOf(x.check));
    expect(got.map(([id]) => id)).toEqual(["data", "platform", "rsyslog", "other"]);
    expect(got[0]).toEqual(["data", SECTIONS.find((s) => s.id === "data")!.title]);
  });

  it("is empty for an empty list", () => {
    expect(presentSections([], () => "data")).toEqual([]);
  });

  it("reads each item once, however many sections there are", () => {
    let calls = 0;
    const list = Array.from({ length: 50 }, (_, i) => ({ area: i % 2 ? "data" : "searches" }));
    presentSections(list, (x) => { calls += 1; return x.area; });
    expect(calls).toBe(list.length);
  });
});
