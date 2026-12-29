import { describe, expect, it } from "vitest";
import {
  checkSummary,
  describeImport,
  importCron,
  importOptions,
  importOptionsProblem,
  importSearch,
  importWhen,
  readImportCheck,
  cronProblem,
  sameMinute,
} from "./importSchedule";
import { IMPORT_SCHEDULE_NAME, readSchedule, saveSchedule } from "./schedule";

describe("the scheduled import", () => {
  it("turns each choice into cron and back", () => {
    for (const frequency of ["15m", "hourly", "4h"] as const) {
      const cron = importCron({ frequency, hour: 0, minute: 0, cron: "" });
      expect(importWhen(cron).frequency).toBe(frequency);
    }
    expect(importCron({ frequency: "15m", hour: 0, minute: 0, cron: "" })).toBe("7,22,37,52 * * * *");
    expect(importCron({ frequency: "daily", hour: 5, minute: 47, cron: "" })).toBe("47 5 * * *");
    expect(importWhen("47 5 * * *")).toMatchObject({ frequency: "daily", hour: 5, minute: 47 });
    expect(importCron({ frequency: "custom", hour: 0, minute: 0, cron: " */10 * * * * " })).toBe("*/10 * * * *");
    expect(importWhen("*/10 * * * *").frequency).toBe("custom");
    expect(describeImport("7,22,37,52 * * * *")).toBe("every 15 minutes");
    expect(describeImport("37 */4 * * *")).toBe("every 4 hours");
    expect(describeImport("47 5 * * *")).toBe("every day at 05:47");
    expect(describeImport("*/10 * * * *")).toBe("on the schedule */10 * * * *");
  });

  it("writes only valid options into the search, and reads them back", () => {
    expect(importSearch({ index: "delvecat_exchange", importNew: false, importHosts: "es-sh" })).toBe("| delvecatimport index=delvecat_exchange");
    const s = importSearch({ index: " hub_x ", importNew: true, importHosts: "es-sh, idx.example.com ,es-sh" });
    expect(s).toBe('| delvecatimport index=hub_x importnew=true importhosts="es-sh,idx.example.com"');
    expect(importOptions(s)).toEqual({ index: "hub_x", importNew: true, importHosts: "es-sh, idx.example.com" });
    expect(importOptions("| delvecatimport index=delvecat_exchange")).toEqual({ index: "delvecat_exchange", importNew: false, importHosts: "" });
    // A bad host list never reaches the search; the page says why.
    expect(importSearch({ index: "x", importNew: true, importHosts: "ok, bad host" })).toBe("| delvecatimport index=x importnew=true");
    expect(importOptionsProblem({ index: "x", importNew: true, importHosts: "ok, bad host" })).toMatch(/^Not host names: bad host/);
    expect(importOptionsProblem({ index: 'x" OR index=*', importNew: false, importHosts: "" })).toMatch(/^Not an index name/);
    expect(importOptionsProblem({ index: "x", importNew: false, importHosts: "bad host" })).toBe(""); // not used
  });

  it("tells when the import can start in the same minute as the scheduled build", () => {
    expect(sameMinute("17 2 * * *", "7,22,37,52 * * * *")).toBe(false);
    expect(sameMinute("22 2 * * *", "7,22,37,52 * * * *")).toBe(true);
    expect(sameMinute("37 3 * * *", "37 */4 * * *")).toBe(false); // hours 0, 4, 8, ...
    expect(sameMinute("37 4 * * 1", "37 */4 * * *")).toBe(true);
    expect(sameMinute("0 2 * * *", "*/5 * * * *")).toBe(true);
    expect(sameMinute("1 2 * * *", "*/5 * * * *")).toBe(false);
    expect(sameMinute("@daily", "*/5 * * * *")).toBe(false); // not a form this reads
  });

  it("reads and saves only the app's import report", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (!init?.method) {
        return new Response(JSON.stringify({ entry: [{ content: { disabled: true, is_scheduled: true, cron_schedule: "7,22,37,52 * * * *", search: "| delvecatimport index=delvecat_exchange" }, acl: { can_write: true } }] }));
      }
      return new Response("{}", { status: 200 });
    };
    const s = await readSchedule(fetchFn, IMPORT_SCHEDULE_NAME);
    expect(s).toMatchObject({ enabled: false, cron: "7,22,37,52 * * * *" });
    expect(calls[0].url).toContain("/servicesNS/nobody/delvecat/saved/searches/Licoryx%20Delvecat%20-%20scheduled%20import");
    await saveSchedule({ enabled: true, cron: "37 * * * *", search: "| delvecatimport index=x" }, fetchFn, IMPORT_SCHEDULE_NAME);
    expect(calls[1].url).toContain("/saved/searches/Licoryx%20Delvecat%20-%20scheduled%20import");
    expect(Object.fromEntries(new URLSearchParams(String(calls[1].init?.body)))).toMatchObject({ disabled: "0", cron_schedule: "37 * * * *", search: "| delvecatimport index=x" });
    const refused = async () => new Response("{}", { status: 403 });
    await expect(saveSchedule({ enabled: true, cron: "37 * * * *", search: "x" }, refused, IMPORT_SCHEDULE_NAME)).rejects.toThrow(/can schedule imports/);
  });

  it("reads the last check, and only what the panel shows", async () => {
    const doc = {
      _key: "indexImport", state: "imported", message: "refreshed ES from index delvecat_exchange", user: "scheduled import",
      refreshed: ["ES", 3], reports: [{ status: "ok", message: "ES: refreshed" }, { status: "ok" }],
    };
    const c = await readImportCheck(async (url) => {
      expect(url).toContain("/storage/collections/data/delvecat_catalog/indexImport");
      return new Response(JSON.stringify(doc));
    });
    expect(c).toMatchObject({ state: "imported", refreshed: ["ES"], reports: [{ status: "ok", message: "ES: refreshed" }] });
    expect(checkSummary(c!)).toBe("Imported");
    expect(await readImportCheck(async () => new Response("", { status: 404 }))).toBeNull();
    expect(await readImportCheck(async () => new Response(JSON.stringify({ state: "whatever" })))).toBeNull();
  });

  it("keeps only text where the panel shows text, whatever else is written there", async () => {
    const doc = { state: "nothing", message: { x: 1 }, user: { name: "x" }, finishedAt: 7, generation: 12, seen: { own: ["hub"] }, reports: [null, "x"] };
    const c = await readImportCheck(async () => new Response(JSON.stringify(doc)));
    expect(c).toEqual({
      state: "nothing", message: "", user: undefined, sid: undefined, index: undefined, importNew: undefined, importHosts: null,
      startedAt: undefined, finishedAt: undefined, added: undefined, refreshed: undefined, generation: "12", reports: [],
    });
  });

  it("checks a cron expression typed by hand", () => {
    for (const ok of ["37 * * * *", "7,22,37,52 * * * *", "0 */4 * * 1-5", "15 3 1 jan mon"]) expect(cronProblem(ok)).toBe("");
    for (const bad of ["every hour", "* * *", "60 * * * *", "5 24 * * *", "* * * * * *", "1 2 3 4 5;"]) expect(cronProblem(bad)).toMatch(/^Not a cron expression/);
  });
});
