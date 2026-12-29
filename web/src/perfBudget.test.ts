import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// scripts/perf.cjs times every page in CI; only a step with a budget can fail it.
const script = readFileSync(new URL("../scripts/perf.cjs", import.meta.url), "utf8");
const steps = [...script.slice(script.indexOf("const steps = [")).matchAll(/^ {4}\["([^"]+)",/gm)].map((m) => m[1]);
const budget = (file: string) => JSON.parse(readFileSync(new URL(`../scripts/${file}`, import.meta.url), "utf8")) as Record<string, unknown>;

describe("perf budgets", () => {
  it("names every step once, the heavy pages among them", () => {
    expect(new Set(steps).size).toBe(steps.length);
    for (const s of ["servers", "scheduler", "microsoft coverage", "findings filter change", "test library filter change"]) expect(steps).toContain(s);
  });

  for (const file of ["perf-budget.json", "perf-budget-scale3.json"]) {
    it(`${file} budgets every step and no other`, () => {
      const b = budget(file);
      const keys = Object.keys(b).filter((k) => !k.startsWith("_"));
      expect(keys.filter((k) => !steps.includes(k)), "budgets for no step").toEqual([]);
      expect(steps.filter((s) => !(s in b)), "steps with no budget").toEqual([]);
      for (const k of keys) expect(typeof b[k], k).toBe("number");
      expect(b._longestTask as number).toBeLessThanOrEqual(1500);
    });
  }

  it("holds a single task to under a second at scale 1.0", () => {
    expect(budget("perf-budget.json")._longestTask as number).toBeLessThan(1000);
  });
});
