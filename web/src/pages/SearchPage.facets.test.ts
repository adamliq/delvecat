import { describe, expect, it } from "vitest";
import { facetUseful } from "./SearchPage";

describe("facetUseful", () => {
  it("hides a filter whose one value every result has", () => {
    expect(facetUseful(new Map([["splunk", 27]]), [], 27)).toBe(false);
    expect(facetUseful(new Map(), [], 27)).toBe(false);
  });
  it("keeps a filter that narrows, or one in use", () => {
    expect(facetUseful(new Map([["splunk", 20]]), [], 27)).toBe(true);
    expect(facetUseful(new Map([["a", 20], ["b", 7]]), [], 27)).toBe(true);
    expect(facetUseful(new Map([["splunk", 27]]), ["splunk"], 27)).toBe(true);
  });
});
