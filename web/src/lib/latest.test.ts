import { describe, expect, it } from "vitest";
import { latest } from "./latest";

const after = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("overlapping loads and query runs", () => {
  it("apply only the result of the one started last", async () => {
    const start = latest();
    const shown: string[] = [];
    const load = async (what: string, ms: number) => {
      const current = start();
      await after(ms);
      if (current()) shown.push(what);
    };
    // a slow default catalog, then a catalog opened from files that is ready first
    await Promise.all([load("default catalog", 30), load("opened from files", 5)]);
    expect(shown).toEqual(["opened from files"]);
    // a query filling a large table, then an example on a table already filled
    await Promise.all([load("query A", 25), load("example B", 0)]);
    expect(shown).toEqual(["opened from files", "example B"]);
  });

  it("keeps the latest current until another starts", () => {
    const start = latest();
    const a = start();
    expect(a()).toBe(true);
    const b = start();
    expect([a(), b()]).toEqual([false, true]);
  });
});
