import { describe, expect, it } from "vitest";
import { trendPositions } from "./trend";

describe("the Health trend's time axis (R-49)", () => {
  it("spaces builds by when they ran, not one step per build", () => {
    const at = ["2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", "2026-11-11T00:00:00Z"].map((a) => ({ at: a }));
    expect(trendPositions(at)).toEqual([0, 0.1, 1]);
  });
  it("falls back to even steps when times are missing or all the same, and centres one build", () => {
    expect(trendPositions([{ at: "x" }, { at: "y" }, { at: "z" }])).toEqual([0, 0.5, 1]);
    expect(trendPositions([{ at: "2026-11-01T00:00:00Z" }, { at: "2026-11-01T00:00:00Z" }])).toEqual([0, 1]);
    expect(trendPositions([{ at: "2026-11-01T00:00:00Z" }])).toEqual([0.5]);
  });
});
