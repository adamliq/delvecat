import { readFileSync } from "node:fs";
import { describe as group, expect, it } from "vitest";
import { buildScheduleOptions, describe, fromCron, IMPORT_SCHEDULE_NAME, isAppSearch, readSchedule, saveSchedule, toCron, type BuildScheduleOptions } from "./schedule";
import { buildSearch, type BuildOptions } from "./splunkBuild";
import { importSearch, type ImportOptions } from "./importSchedule";
import { sendSuffix, type SendOptions } from "./sending";

// The searches the app's schedule endpoint (delvecat_ingest.schedule) writes for these
// options; ingestion/tests/test_schedule.py checks the endpoint against the same file.
const CASES = JSON.parse(readFileSync(new URL("../../../ingestion/tests/fixtures/schedule_searches.json", import.meta.url), "utf8")) as {
  build: { options: BuildScheduleOptions; sendIndex?: string; send?: SendOptions; search: string }[];
  import: { options: ImportOptions; search: string }[];
};
const asBuildOptions = ({ role, ...o }: BuildScheduleOptions): BuildOptions => ({ instance: "", instanceName: "", ...o, delvecatRole: role ?? "" });

group("scheduled builds", () => {
  it("turns daily and weekly times into cron and back", () => {
    expect(toCron({ frequency: "daily", hour: 2, minute: 17, day: 1, cron: "" })).toBe("17 2 * * *");
    expect(toCron({ frequency: "weekly", hour: 3, minute: 30, day: 1, cron: "" })).toBe("30 3 * * 1");
    expect(toCron({ frequency: "custom", hour: 0, minute: 0, day: 0, cron: " 0 */6 * * * " })).toBe("0 */6 * * *");
    expect(fromCron("30 3 * * 1")).toMatchObject({ frequency: "weekly", hour: 3, minute: 30, day: 1 });
    expect(fromCron("0 */6 * * *").frequency).toBe("custom");
    expect(describe("17 2 * * *")).toBe("every day at 02:17");
    expect(describe("30 3 * * 1")).toBe("every Monday at 03:30");
  });

  it("reads the app's report and saves only it", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (!init?.method) {
        return new Response(JSON.stringify({ entry: [{ updated: "2026-11-24T09:00:00+00:00", content: { disabled: false, is_scheduled: true, cron_schedule: "17 2 * * *", search: "| delvecatbuild", next_scheduled_time: "2026-11-25 02:17:00 UTC" }, acl: { can_write: true } }] }), { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };
    const s = await readSchedule(fetchFn);
    expect(s).toMatchObject({ enabled: true, cron: "17 2 * * *", canWrite: true, updated: "2026-11-24T09:00:00+00:00" });
    expect(new Date(s!.nextRun!).toISOString()).toBe("2026-11-25T02:17:00.000Z");
    // Saved through the app's endpoint, which writes the search: the page sends options only.
    await saveSchedule({ report: "build", enabled: false }, fetchFn);
    const post = calls[1];
    expect(post.url).toContain("/splunkd/__raw/services/delvecat/schedule");
    expect(post.url).not.toContain("saved/searches");
    expect(JSON.parse(String(post.init?.body))).toEqual({ report: "build", enabled: false });
    const options = buildScheduleOptions(asBuildOptions(CASES.build[0].options));
    await saveSchedule({ report: "build", enabled: true, cron: "30 3 * * 1", options, sendIndex: "hub" }, fetchFn);
    const sent = JSON.parse(String(calls[2].init?.body));
    expect(sent).toEqual({ report: "build", enabled: true, cron: "30 3 * * 1", options, sendIndex: "hub" });
    expect(sent).not.toHaveProperty("search");
  });

  it("says what the endpoint said when it refuses", async () => {
    const answer = (status: number, body: unknown) => async () => new Response(JSON.stringify(body), { status });
    await expect(saveSchedule({ report: "build", enabled: false }, answer(400, { error: "Not a host name." }))).rejects.toThrow("Not a host name.");
    await expect(saveSchedule({ report: "import", enabled: false }, answer(403, {}))).rejects.toThrow(/can schedule imports/);
    await expect(saveSchedule({ report: "build", enabled: false }, answer(404, {}))).rejects.toThrow(/endpoint is not available/);
  });

  it("refuses a $ or a backtick in the options before asking the endpoint", async () => {
    // Splunk fills $name$ tokens in when a report is started, so the endpoint refuses them.
    let asked = false;
    const fetchFn = async () => { asked = true; return new Response("{}", { status: 200 }); };
    const options = { ...buildScheduleOptions(asBuildOptions(CASES.build[0].options)), instanceName: "$q$" };
    await expect(saveSchedule({ report: "build", enabled: true, cron: "17 2 * * *", options }, fetchFn)).rejects.toThrow(/instanceName may not hold \$/);
    await expect(saveSchedule({ report: "import", enabled: true, cron: "17 2 * * *", options: { index: "hub", importNew: true, importHosts: "`m`" } }, fetchFn)).rejects.toThrow(/importHosts/);
    expect(asked).toBe(false);
    expect(isAppSearch('| delvecatbuild instancename="$q$"')).toBe(false);
  });

  it("makes the searches the endpoint writes, from the options it sends", () => {
    for (const c of CASES.build) {
      const o = asBuildOptions(c.options);
      expect(buildSearch(o) + (c.sendIndex ? sendSuffix(c.sendIndex, c.send) : "")).toBe(c.search);
      expect(buildScheduleOptions(o)).toEqual({ ...c.options, searchTimeout: Math.round(c.options.searchTimeout) });
      expect(isAppSearch(c.search)).toBe(true);
    }
    for (const c of CASES.import) {
      expect(importSearch(c.options)).toBe(c.search);
      expect(isAppSearch(c.search, IMPORT_SCHEDULE_NAME)).toBe(true);
    }
    // The parts go with what they need, as a build runs them.
    expect(buildScheduleOptions(asBuildOptions({ parts: ["fields"], searchTimeout: 300, redact: "none" })).parts).toEqual(expect.arrayContaining(["fields", "inventory"]));
  });

  it("tells a search written past the page", () => {
    expect(isAppSearch("| delvecatbuild")).toBe(true);
    expect(isAppSearch('| delvecatbuild instancename="a | b"')).toBe(true);
    expect(isAppSearch("| delvecatbuild | outputlookup x")).toBe(false);
    expect(isAppSearch("| delvecatbuild `macro`")).toBe(false);
    expect(isAppSearch("| delvecatbuild [| makeresults]")).toBe(false);
    expect(isAppSearch("search index=_internal")).toBe(false);
    expect(isAppSearch("| delvecatimport index=x | delete", IMPORT_SCHEDULE_NAME)).toBe(false);
    expect(isAppSearch("| delvecatbuild", IMPORT_SCHEDULE_NAME)).toBe(false);
  });

  it("reads the next run in any of Splunk's time zones as a time the page can show", async () => {
    const read = async (next: unknown) => (await readSchedule(async () => new Response(JSON.stringify({
      entry: [{ content: { disabled: false, is_scheduled: true, cron_schedule: "17 2 * * *", search: "| delvecatbuild", next_scheduled_time: next } }],
    }))))!.nextRun;
    const local = (v?: string) => {
      const d = new Date(v ?? "");
      return Number.isNaN(d.getTime()) ? "Invalid Date" : [d.getFullYear(), d.getMonth() + 1, d.getDate(), d.getHours(), d.getMinutes()].join(" ");
    };
    // Zone names are ambiguous (IST is India, Ireland or Israel): the time is Splunk's own clock's, as the schedule is
    for (const zone of ["CET", "CEST", "IST", "AEDT", "PST"]) expect(local(await read(`2026-11-29 02:17:00 ${zone}`)), zone).toBe("2026 11 29 2 17");
    expect(new Date((await read("2026-11-29 02:17:00 GMT"))!).toISOString()).toBe("2026-11-29T02:17:00.000Z");
    expect(new Date((await read("2026-11-29 02:17:00 +0100"))!).toISOString()).toBe("2026-11-29T01:17:00.000Z");
    expect(new Date((await read(1795915020))!).toISOString()).toBe("2026-11-29T01:17:00.000Z"); // epoch seconds
    expect(await read("soon")).toBeUndefined();
    expect(await read("")).toBeUndefined();
  });
});
