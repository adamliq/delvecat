import { describe, expect, it } from "vitest";
import { LOOK_BACK_DAYS, readRetention, retentionAdvice, spanWords } from "./indexRetention";

const DAY = 86_400;

describe("index retention", () => {
  it("reads frozenTimePeriodInSecs with a GET of the index, and nothing else", async () => {
    const calls: [string, RequestInit | undefined][] = [];
    const ok = async (u: string, i?: RequestInit) => {
      calls.push([u, i]);
      return new Response(JSON.stringify({ entry: [{ content: { frozenTimePeriodInSecs: "1209600" } }] }));
    };
    expect(await readRetention("delvecat_exchange", ok)).toBe(14 * DAY);
    expect(calls[0][0]).toContain("/splunkd/__raw/services/data/indexes/delvecat_exchange?output_mode=json");
    expect(calls[0][1]?.method).toBeUndefined();
    expect(await readRetention("x", async () => new Response("", { status: 404 }))).toBeNull();
    expect(await readRetention("x", async () => { throw new Error("offline"); })).toBeNull();
    expect(await readRetention("x", async () => new Response(JSON.stringify({ entry: [{ content: {} }] })))).toBeNull();
    // Not an index name: nothing is asked.
    calls.length = 0;
    expect(await readRetention('a" OR 1', ok)).toBeNull();
    expect(calls).toEqual([]);
  });

  it("warns when copies can age out before the next arrives", () => {
    const a = retentionAdvice("x", 1 * DAY, [DAY, undefined]);
    expect(a?.tone).toBe("warning");
    expect(a?.text).toContain("keeps events for 24 hours, less than twice the time between copies (up to 24 hours)");
    expect(a?.text).toContain("at least 2 days");
    expect(retentionAdvice("x", 3 * DAY, [DAY])).toBeNull();
  });

  it("notes a retention longer than the look-back", () => {
    const a = retentionAdvice("x", 90 * DAY, [DAY]);
    expect(a?.tone).toBe("note");
    expect(a?.text).toContain(`imports look back ${LOOK_BACK_DAYS} days only`);
    expect(a?.text).toContain("(at least 2 days, twice the time between copies)");
    expect(retentionAdvice("x", 90 * DAY, [])?.text).not.toContain("twice");
    expect(retentionAdvice("x", null, [DAY])).toBeNull();
    expect(spanWords(3600)).toBe("1 hour");
    expect(spanWords(10 * DAY)).toBe("10 days");
  });
});
