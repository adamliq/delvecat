import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { isScheduledSearch, schedRow, schedulerLoad, secondsText, stackLoad, windowText } from "./schedulerLoad";

const search = (name: string, cron: string, extra: Record<string, unknown> = {}, usage?: Record<string, unknown>) =>
  ({ id: `a:savedSearch:${name}`, type: "savedSearch", name, product: "splunk", instance: "a",
    properties: { isScheduled: true, cronSchedule: cron, ...extra }, ...(usage ? { usage: { scheduler: usage } } : {}) }) as unknown as Entity;

describe("scheduler load", () => {
  it("counts starts by minute of the hour and finds the busiest", () => {
    const rows = [
      search("a", "*/15 * * * *"),
      search("b", "0 * * * *"),
      search("c", "0,30 7 * * *"),
      search("d", "bad cron"),
    ].map(schedRow);
    const load = stackLoad("a", rows);
    expect(load.byMinute[0]).toBe(3);
    expect(load.byMinute[15]).toBe(1);
    expect(load.byMinute[30]).toBe(2);
    expect(load.byMinute.reduce((x, y) => x + y, 0)).toBe(4 + 1 + 2);
    expect(load.busiest.map((b) => [b.minute, b.count])).toEqual([[0, 3], [30, 2], [15, 1], [45, 1]]);
    expect(load.busiest[0].searches.map((r) => r.entity.name)).toEqual(["a", "b", "c"]);
    expect(load.unreadable).toBe(1);
    expect(load.byFrequency).toEqual([
      { label: "Every 6 to 15 minutes", count: 1 },
      { label: "Every 16 to 60 minutes", count: 1 },
      { label: "Every few hours to daily", count: 1 },
      { label: "Schedule not understood", count: 1 },
    ]);
    expect(load.hasRuns).toBe(false);
  });

  it("reads scheduler figures, skip reasons and run time a day", () => {
    const r = schedRow(search("x", "*/5 * * * *", { allowSkew: "5m" }, {
      total: 10, skipped: 2, failed: 1, avgRuntimeSecs: 3, maxRuntimeSecs: 9, window: "-24h", skipReasons: { "too many": 2 },
    }));
    expect(r).toMatchObject({ runs: 10, skipped: 2, failed: 1, movable: true, perDay: 288, dailySecs: 864, skipReasons: { "too many": 2 } });
    expect(schedRow(search("y", "0 * * * *", { scheduleWindow: null, allowSkew: "0" })).movable).toBe(false);
    expect(schedRow(search("z", "0 * * * *", { scheduleWindow: "auto" })).movable).toBe(true);
    const load = stackLoad("a", [r]);
    expect(load).toMatchObject({ hasRuns: true, runs: 10, skipped: 2, failed: 1, window: "-24h" });
  });

  it("rounds run time a day, so the CSV has no float noise", () => {
    // 0.099 * 96 is 9.504000000000001 in floating point.
    const r = schedRow(search("x", "*/15 * * * *", {}, { total: 10, avgRuntimeSecs: 0.099 }));
    expect(r.perDay).toBe(96);
    expect(r.dailySecs).toBe(9.504);
  });

  it("leaves out disabled and unscheduled searches", () => {
    expect(isScheduledSearch(search("on", "* * * * *"))).toBe(true);
    expect(isScheduledSearch({ ...search("off", "* * * * *"), disabled: true } as Entity)).toBe(false);
    expect(isScheduledSearch(search("never", "* * * * *", { isScheduled: false }))).toBe(false);
  });

  it("has one entry per stack of the demo catalog, with its skipped runs", () => {
    const loads = schedulerLoad(new Catalog(demoBundle()));
    expect(loads.map((l) => l.stack)).toEqual(expect.arrayContaining(["acme", "acme-stg"]));
    const acme = loads.find((l) => l.stack === "acme")!;
    expect(acme.rows.every((r) => !r.entity.disabled)).toBe(true);
    expect(acme.skipped).toBeGreaterThan(0);
    expect(acme.rows.find((r) => r.entity.name === "Web - Hourly Status Summary")?.skipReasons).toBeDefined();
    // Every start of every readable schedule is counted once.
    expect(acme.byMinute.reduce((x, y) => x + y, 0)).toBe(acme.rows.reduce((t, r) => t + (r.minutes?.length ?? 0), 0));
  });

  it("words windows and durations", () => {
    expect(windowText("-24h")).toBe("the last 24 hours");
    expect(windowText("-1d")).toBe("the last day");
    expect(windowText(undefined)).toBe("the window the build read");
    expect(secondsText(0.4)).toBe("0.4 s");
    expect(secondsText(45)).toBe("45 s");
    expect(secondsText(600)).toBe("10.0 min");
    expect(secondsText(9000)).toBe("2.5 h");
  });
});
