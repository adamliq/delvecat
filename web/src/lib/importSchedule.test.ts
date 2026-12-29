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
  expectedIntervalMinutes,
  intervalWords,
  overdue,
  senderState,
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
    // Saved through the app's endpoint: the options go, never the search text.
    const options = { index: "x", importNew: false, importHosts: "" };
    await saveSchedule({ report: "import", enabled: true, cron: "37 * * * *", options }, fetchFn);
    expect(calls[1].url).toContain("/services/delvecat/schedule");
    expect(JSON.parse(String(calls[1].init?.body))).toEqual({ report: "import", enabled: true, cron: "37 * * * *", options });
    const refused = async () => new Response("{}", { status: 403 });
    await expect(saveSchedule({ report: "import", enabled: true, cron: "37 * * * *", options }, refused)).rejects.toThrow(/can schedule imports/);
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

  it("keeps the size limits a search was saved with, and checks them", () => {
    const o = importOptions("| delvecatimport index=hub maxparts=20000 maxsize=4000");
    expect(o).toMatchObject({ index: "hub", maxParts: 20000, maxSizeMb: 4000 });
    expect(importSearch(o)).toBe("| delvecatimport index=hub maxparts=20000 maxsize=4000");
    // The defaults are not written.
    expect(importSearch({ ...o, maxParts: 8192, maxSizeMb: undefined })).toBe("| delvecatimport index=hub");
    expect(importOptionsProblem({ ...o, maxParts: 0 })).toMatch(/Most parts must be a whole number/);
    expect(importOptionsProblem({ ...o, maxSizeMb: 1.5 })).toMatch(/Most size/);
    expect(importOptionsProblem(o)).toBe("");
  });

  it("checks a cron expression typed by hand", () => {
    for (const ok of ["37 * * * *", "7,22,37,52 * * * *", "0 */4 * * 1-5", "15 3 1 jan mon"]) expect(cronProblem(ok)).toBe("");
    for (const bad of ["every hour", "* * *", "60 * * * *", "5 24 * * *", "* * * * * *", "1 2 3 4 5;"]) expect(cronProblem(bad)).toMatch(/^Not a cron expression/);
  });

  it("reads the record, the stacks that wait and the senders, field by field", async () => {
    const doc = {
      state: "nothing", message: "nothing new", failuresInRow: 2, failingSince: "2026-12-29T09:07:00Z", skippedInRow: -1,
      lastImported: { at: "2026-12-29T08:07:00Z", added: ["SOC", 1], refreshed: "ES" },
      runs: [{ state: "failed", added: 1.5, decide: 4294967296, problem: "x" }, { state: "weird" }, null],
      needsDecision: ["SOC", { x: 1 }],
      senders: [{ stack: "ES", ids: ["es"], host: "es-sh", missing: "yes", newerIncomplete: { generation: "g", parts: "9" } }, { stack: 1, host: "x" }],
    };
    const c = (await readImportCheck(async () => new Response(JSON.stringify(doc))))!;
    expect(c.failuresInRow).toBe(2);
    expect(c.skippedInRow).toBeUndefined();
    expect(c.lastImported).toEqual({ at: "2026-12-29T08:07:00Z", added: ["SOC"], refreshed: [], generation: undefined });
    expect(c.runs).toEqual([{ state: "failed", added: 0, refreshed: 0, decide: 0, problem: "x", startedAt: undefined, finishedAt: undefined }]);
    expect(c.needsDecision).toEqual(["SOC"]);
    expect(c.senders).toHaveLength(1);
    expect(c.senders![0]).toMatchObject({ stack: "ES", host: "es-sh", missing: undefined, newerIncomplete: { generation: "g", parts: 0, received: 0 } });
    expect(checkSummary(c)).toBe("Nothing taken: 1 new stack waits for you");
  });

  it("knows how often a schedule runs, and when it is overdue", () => {
    expect(expectedIntervalMinutes("7,22,37,52 * * * *")).toBe(15);
    expect(expectedIntervalMinutes("37 * * * *")).toBe(60);
    expect(expectedIntervalMinutes("37 */4 * * *")).toBe(240);
    expect(expectedIntervalMinutes("17 2 * * *")).toBe(1440);
    expect(expectedIntervalMinutes("17 2 * * 1")).toBe(10080);
    expect(expectedIntervalMinutes("0 9,17 * * *")).toBe(960); // the night is the longest wait
    for (const unknown of ["17 2 1 * *", "17 2 * * 1-5", "every hour", ""]) expect(expectedIntervalMinutes(unknown)).toBeNull();
    const now = Date.parse("2026-12-29T12:00:00Z");
    expect(overdue("7,22,37,52 * * * *", "2026-12-29T11:00:00Z", now)).toEqual({ since: "2026-12-29T11:00:00Z", every: 15 });
    expect(overdue("7,22,37,52 * * * *", "2026-12-29T11:30:00Z", now)).toBeNull();
    expect(overdue("37 * * * *", undefined, now)).toBeNull();
    expect(overdue("17 2 1 * *", "2025-01-01T00:00:00Z", now)).toBeNull();
    // Turned on (saved) just now: not late until it has had its turns, however old the last run.
    expect(overdue("7,22,37,52 * * * *", "2026-12-20T11:00:00Z", now, "2026-12-29T11:50:00Z")).toBeNull();
    expect(overdue("7,22,37,52 * * * *", "2026-12-20T11:00:00Z", now, "2026-12-29T11:00:00Z")).toEqual({ since: "2026-12-20T11:00:00Z", every: 15 });
    expect([intervalWords(15), intervalWords(60), intervalWords(240), intervalWords(1440)]).toEqual(["15 minutes", "1 hour", "4 hours", "1 day"]);
  });

  it("tells each sender's state", () => {
    const now = Date.parse("2026-12-29T12:00:00Z");
    const base = { stack: "ES", ids: ["es"], host: "es-sh", generation: "g1", heldGeneration: "g1", newestSentAt: "2026-12-29T03:00:00Z" };
    expect(senderState(base, now)).toEqual({ state: "current" });
    expect(senderState({ ...base, generation: "g2" }, now).state).toBe("waiting");
    expect(senderState({ ...base, heldGeneration: undefined }, now).state).toBe("notImported");
    // Quiet after the Imports tab's stale days (default 7), not before: a weekly sender is not.
    expect(senderState({ ...base, newestSentAt: "2026-12-25T03:00:00Z" }, now).state).toBe("current");
    expect(senderState({ ...base, newestSentAt: "2026-12-21T03:00:00Z" }, now)).toEqual({ state: "quiet", days: 8 });
    expect(senderState({ ...base, newestSentAt: "2026-12-25T03:00:00Z" }, now, 2)).toEqual({ state: "quiet", days: 4 });
    const arriving = { generation: "g2", parts: 9, received: 4, firstSeenAt: "2026-12-29T11:30:00Z" };
    expect(senderState({ ...base, newerIncomplete: arriving }, now).state).toBe("arriving");
    expect(senderState({ ...base, newerIncomplete: { ...arriving, firstSeenAt: "2026-12-29T10:30:00Z" } }, now).state).toBe("stuck");
    expect(senderState({ ...base, missing: true, heldSentAt: "2026-11-29T12:00:00Z" }, now)).toEqual({ state: "missing", days: 30 });
    expect(senderState({ ...base, newerUnreadable: true }, now).state).toBe("unreadable");
  });
});
