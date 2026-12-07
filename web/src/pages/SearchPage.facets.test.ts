import { describe, expect, it } from "vitest";
import { facetUseful, relaxations } from "./SearchPage";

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

describe("relaxations", () => {
  it("lists what each dropped filter gives, most first, leaving out those that give none", () => {
    // Results only with no search words and neither filter: dropping one alone finds nothing.
    const r = relaxations((q, f) => (q || f.health || f.app ? 0 : 9), "acme", { health: ["warning"], app: ["search"] });
    expect(r).toEqual([]);
    const r2 = relaxations((q, f) => (q ? 0 : 4) + (f.health ? 0 : 7), "acme", { health: ["warning"] });
    expect(r2).toEqual([{ drop: "health", n: 7 }, { drop: "q", n: 4 }]);
  });
});
