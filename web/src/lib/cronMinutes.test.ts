import { describe, expect, it } from "vitest";
import { cronMinutes, frequencyLabel, parseCronField, runsPerDay } from "./cronMinutes";

describe("cron minute field", () => {
  it("reads every form Splunk accepts", () => {
    expect(cronMinutes("* * * * *")).toHaveLength(60);
    expect(cronMinutes("*/15 * * * *")).toEqual([0, 15, 30, 45]);
    expect(cronMinutes("5 * * * *")).toEqual([5]);
    expect(cronMinutes("7,22,37,52 * * * *")).toEqual([7, 22, 37, 52]);
    expect(cronMinutes("10-14 * * * *")).toEqual([10, 11, 12, 13, 14]);
    expect(cronMinutes("2-30/7 * * * *")).toEqual([2, 9, 16, 23, 30]);
    expect(cronMinutes("50/5 * * * *")).toEqual([50, 55]);
    expect(cronMinutes("0,*/20,5-6 * * * *")).toEqual([0, 5, 6, 20, 40]);
    expect(cronMinutes("  3   1 * * 1 ")).toEqual([3]);
  });

  it("says when it cannot read a schedule", () => {
    expect(cronMinutes("")).toBeUndefined();
    expect(cronMinutes("60 * * * *")).toBeUndefined();
    expect(cronMinutes("*/0 * * * *")).toBeUndefined();
    expect(cronMinutes("5-1 * * * *")).toBeUndefined();
    expect(cronMinutes("a * * * *")).toBeUndefined();
    expect(cronMinutes("1-2-3 * * * *")).toBeUndefined();
    expect(cronMinutes("* * * *")).toBeUndefined();
    expect(cronMinutes("@hourly")).toBeUndefined();
  });

  it("reads day and month names", () => {
    expect(parseCronField("MON-FRI", 0, 7, { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 })).toEqual([1, 2, 3, 4, 5]);
  });
});

describe("runs a day", () => {
  it("multiplies minutes by hours and days", () => {
    expect(runsPerDay("*/5 * * * *")).toBe(288);
    expect(runsPerDay("0 * * * *")).toBe(24);
    expect(runsPerDay("0 7 * * *")).toBe(1);
    expect(runsPerDay("0 7 * * 1")).toBeCloseTo(1 / 7);
    expect(runsPerDay("0 7 * * 0,7")).toBeCloseTo(1 / 7);
    expect(runsPerDay("0 7 1 * *")).toBeCloseTo(1 / 30.44);
    expect(runsPerDay("0 7 * 1 *")).toBeCloseTo(1 / 12);
    expect(runsPerDay("nonsense")).toBeUndefined();
  });

  it("groups searches by how often they run", () => {
    expect(frequencyLabel(1440)).toBe("Every 5 minutes or more often");
    expect(frequencyLabel(96)).toBe("Every 6 to 15 minutes");
    expect(frequencyLabel(48)).toBe("Every 16 to 60 minutes");
    expect(frequencyLabel(1)).toBe("Every few hours to daily");
    expect(frequencyLabel(1 / 7)).toBe("Less than daily");
    expect(frequencyLabel(undefined)).toBe("Schedule not understood");
  });
});
