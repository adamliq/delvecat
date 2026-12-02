import { describe, expect, it } from "vitest";
import { AREAS, areaOfType, contrast, markOf, SURFACE } from "./marks";
import { TYPE_CODES } from "./typeCodes";

const TYPES = [...Object.keys(TYPE_CODES), "deploymentServer"];

describe("type marks", () => {
  it("gives each area its own shape", () => {
    expect(new Set(AREAS.map((a) => a.shape)).size).toBe(AREAS.length);
  });
  it.each(["light", "dark"] as const)("keeps every fill at least 3:1 on the %s surface, letters at least 4.5:1", (theme) => {
    for (const t of TYPES) {
      const m = markOf(t)[theme];
      expect(contrast(m.fill, SURFACE[theme]), `${t} fill`).toBeGreaterThanOrEqual(3);
      expect(contrast(m.ink, m.fill), `${t} letters`).toBeGreaterThanOrEqual(4.5);
    }
  });
  it("draws one type the same wherever it is (its area, not the graph's stage)", () => {
    expect(areaOfType("savedSearch")).toBe("use");
    expect(areaOfType("index")).toBe("data");
    expect(areaOfType("host")).toBe("data");
    expect(areaOfType("forwarder")).toBe("inputs");
    expect(areaOfType("deploymentServer")).toBe("inputs");
    expect(markOf("savedSearch").shape).toBe("triangle");
    expect(markOf("role").shape).toBe("diamond");
    expect(markOf("correlationSearch").shape).toBe("pentagon");
  });
  it("fixes the cases the review measured: dark-mode Host and the letters on Role", () => {
    expect(contrast(markOf("host").dark.fill, SURFACE.dark)).toBeGreaterThanOrEqual(3);
    const role = markOf("role");
    expect(contrast(role.light.ink, role.light.fill)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(role.dark.ink, role.dark.fill)).toBeGreaterThanOrEqual(4.5);
  });
});
