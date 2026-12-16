import { describe, expect, it } from "vitest";
import { CORE_FACETS, FACET_TITLES, groupMore, moreGroupOf } from "./SearchPage";

describe("More filters by area", () => {
  it("puts every known filter outside the core ones in an area", () => {
    const loose = Object.keys(FACET_TITLES).filter((f) => !CORE_FACETS.has(f) && moreGroupOf(f) === "Other");
    expect(loose).toEqual([]);
  });
  it("lists areas in order and filters alphabetically by title, structured properties under Governance", () => {
    const groups = groupMore(["soarApp", "tag", "p.costCentre", "classification", "zzNew"], (f) => FACET_TITLES[f] ?? "Cost centre");
    expect(groups).toEqual([
      ["Governance", ["classification", "p.costCentre", "tag"]],
      ["SOAR", ["soarApp"]],
      ["Other", ["zzNew"]],
    ]);
  });
});
