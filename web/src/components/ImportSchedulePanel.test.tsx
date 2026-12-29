import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { checksRun, ImportSchedulePanel, importPanelMode } from "./ImportSchedulePanel";
import type { Schedule } from "../lib/schedule";

const off: Schedule = { enabled: false, cron: "7,22,37,52 * * * *", search: "| delvecatimport index=delvecat_exchange", canWrite: true };
const on: Schedule = { ...off, enabled: true, cron: "37 * * * *", search: '| delvecatimport index=hub_x importnew=true importhosts="es-sh"', nextRun: "2026-12-29T10:37:00Z" };
const render = (role: "master" | "slave" | "" | undefined, current: Schedule | null, more: Partial<Parameters<typeof ImportSchedulePanel>[0]["initial"]> = {}) =>
  renderToStaticMarkup(<MemoryRouter><ImportSchedulePanel role={role} onImported={() => undefined} initial={{ current, ...more }} /></MemoryRouter>);

describe("ImportSchedulePanel", () => {
  it("is offered to a master only, and to others only to turn it off", () => {
    expect(importPanelMode("master", off)).toBe("form");
    expect(importPanelMode("slave", off)).toBe("hidden");
    expect(importPanelMode("", null)).toBe("hidden");
    expect(importPanelMode("", on)).toBe("turnOff");
    // Not known yet (the Build page still reading it): nothing, not "turn it off".
    expect(importPanelMode(undefined, on)).toBe("hidden");
    expect(render("slave", off)).toBe("");
    expect(render("", off)).toBe("");
    const html = render("slave", on);
    expect(html).toContain("This Delvecat is not");
    expect(html).toContain(">Turn off</button>");
    expect(html).not.toContain("Check now");
  });

  it("shows a master the state, the next run and the options saved", () => {
    const html = render("master", on);
    expect(html).toContain("Checks index <code>hub_x</code> every hour; next at");
    expect(html).toContain("and adds new stacks from es-sh");
    expect(html).toContain('value="hub_x"');
    expect(html).toContain('<option value="hourly" selected="">Every hour</option>');
    expect(html).toContain('value="es-sh"');
    expect(html).toContain("Update the schedule");
    expect(html).toContain("Check now");
    const fresh = render("master", off);
    expect(fresh).toContain("Off: stacks imported from an index are refreshed only by builds");
    expect(fresh).toContain('<option value="15m" selected="">Every 15 minutes</option>');
    expect(fresh).toContain(">Turn on</button>");
  });

  it("warns when the scheduled build starts in the same minute, and shows the last check", () => {
    const build: Schedule = { enabled: true, cron: "37 2 * * *", search: "| delvecatbuild", canWrite: true };
    const html = render("master", on, {
      build,
      last: { state: "skipped", message: "not checked: a build started by carol is still running", user: "scheduled import", finishedAt: "2026-12-29T09:37:05Z", reports: [{ status: "failed", message: "ES: damaged" }, { status: "ok", message: "fine" }] },
    });
    expect(html).toContain("The scheduled build (every day at 02:37) can start in the same minute");
    expect(html).toContain("Last check: Skipped");
    expect(html).toContain("Not checked: a build started by carol is still running");
    expect(html).toContain("ES: damaged");
    expect(html).not.toContain("fine</li>");
  });

  it("shows nothing while the role is not known yet", () => {
    expect(render(undefined, on)).toBe("");
  });

  it("checks a cron expression typed by hand, and ties the message to its field", () => {
    const html = render("master", { ...on, cron: "every hour" });
    expect(html).toContain('<option value="custom" selected="">Custom (cron)</option>');
    expect(html).toMatch(/<p class="error small" id="import-schedule-problem" role="alert">Not a cron expression/);
    expect(html).toMatch(/aria-invalid="true" aria-describedby="import-schedule-problem" value="every hour"/);
    expect(html).toMatch(/<button type="submit" class="btn" disabled="">Update the schedule/);
    expect(html).toMatch(/<button type="button" class="btn btn-small">Check now/); // the options are fine
    const bad = render("master", { ...on, search: '| delvecatimport index=x importnew=true importhosts="a b"' });
    expect(bad).toMatch(/aria-invalid="true" aria-describedby="import-schedule-problem" value="a b"/);
    expect(bad).toMatch(/aria-invalid="false" spellCheck="false" placeholder="delvecat_exchange" value="x"/);
  });

  it("says when the app has no import report, and lets only publishers change it", () => {
    expect(render("master", null)).toContain("scheduled import report is not in this app");
    expect(render("master", { ...on, canWrite: false })).toContain("Only catalog publishers (delvecat_publisher) and admins can change the scheduled import.");
  });

  it("flags a saved search the page did not write", () => {
    expect(render("master", { ...on, search: "| delvecatimport index=hub_x | outputlookup x" })).toContain("not one this page writes");
    expect(render("master", on)).not.toContain("not one this page writes");
  });

  it("shows the last import, the streaks and the recent checks, not only the last one", () => {
    const html = render("master", on, {
      last: {
        state: "failed", message: "nothing imported: could not look", finishedAt: new Date().toISOString(),
        failuresInRow: 3, failingSince: "2026-12-29T09:07:00Z", skippedInRow: 1,
        lastImported: { at: "2026-12-29T08:07:00Z", added: ["SOC"], refreshed: ["ES", "IT"] },
        runs: [
          { state: "failed", added: 0, refreshed: 0, decide: 0, problem: "could not look", finishedAt: "2026-12-29T09:37:00Z" },
          { state: "imported", added: 1, refreshed: 2, decide: 0, finishedAt: "2026-12-29T08:07:00Z" },
        ],
      },
    });
    expect(html).toContain("3 checks in a row failed since");
    expect(html).not.toContain("checks in a row were skipped"); // one skip is not a streak
    expect(html).toMatch(/Last import: [^<]+, added 1, refreshed 2<span class="muted"> \(SOC, ES, IT\)/);
    expect(html).toContain("Recent checks (2)");
    expect(html).toContain("<td>could not look</td>");
    const none = render("master", on, { last: { state: "nothing", message: "nothing new", finishedAt: new Date().toISOString() } });
    expect(none).toContain("No check has imported anything yet.");
  });

  it("says when new stacks wait for a person, with a way to the Imports tab", () => {
    const html = render("master", on, {
      last: { state: "nothing", message: "nothing new in index hub_x; 2 new stacks wait for you", finishedAt: new Date().toISOString(),
        needsDecision: ["SOC", "IT"], reports: [{ status: "decide", message: "SOC: new, sent by several hosts" }] },
    });
    expect(html).toContain("Last check: Nothing taken: 2 new stacks wait for you");
    expect(html).toContain('href="/build?tab=imports&amp;section=build-transfer"');
    expect(html).toContain('<li class="notice">SOC: new, sent by several hosts</li>');
  });

  it("counts the stacks waiting only while checks run, since none comes to clear them otherwise", () => {
    expect([checksRun("master", on), checksRun("master", off), checksRun("", on), checksRun(undefined, on), checksRun("master", null)])
      .toEqual([true, false, false, false, false]);
    const last = { state: "nothing" as const, message: "nothing new", finishedAt: new Date().toISOString(), needsDecision: ["SOC"] };
    expect(render("master", on, { last })).toContain("1 new stack waits for you</strong> (as of the last check, ");
    expect(render("master", off, { last })).not.toContain("waits for you</strong>");
  });

  it("shows a recent run whatever count of waiting stacks the shared document says", () => {
    // A count is never used to size anything: a huge one must not break the page.
    const runs = [{ state: "nothing" as const, added: 0, refreshed: 0, decide: 4294967296 }, { state: "nothing" as const, added: 0, refreshed: 0, decide: 0 }];
    const html = render("master", on, { last: { state: "nothing", message: "x", finishedAt: new Date().toISOString(), runs } });
    expect(html).toContain("Nothing taken: 4294967296 new stacks wait for you");
  });

  it("flags a schedule that has stopped running, only once a few runs are missed", () => {
    const old = { state: "nothing" as const, message: "nothing new", finishedAt: new Date(Date.now() - 4 * 3600_000).toISOString() };
    expect(render("master", on, { last: old })).toContain("No check has run since");
    expect(render("master", on, { last: old })).toContain("expected every 1 hour");
    const recent = { ...old, finishedAt: new Date(Date.now() - 2 * 3600_000).toISOString() };
    expect(render("master", on, { last: recent })).not.toContain("No check has run since");
    expect(render("master", off, { last: old })).not.toContain("No check has run since"); // off: not expected
  });

  it("lists the senders, with what is wrong and what to look at", () => {
    const now = Date.now();
    const iso = (ms: number) => new Date(now - ms).toISOString();
    const html = render("master", on, {
      last: {
        state: "nothing", message: "nothing new", finishedAt: iso(0),
        senders: [
          { stack: "ES", ids: ["es"], host: "es-sh", generation: "g1", heldGeneration: "g1", newestSentAt: iso(3600_000), heldSentAt: iso(3600_000) },
          { stack: "IT", ids: ["it"], host: "it-sh", generation: "g2", heldGeneration: "g2", newestSentAt: iso(3600_000),
            newerIncomplete: { generation: "g3", parts: 9, received: 4, firstSeenAt: iso(3 * 3600_000) } },
          { stack: "OT", ids: ["ot"], host: "ot-sh", generation: "g4", heldGeneration: "g4", newestSentAt: iso(9 * 86400_000) },
          { stack: "Old", ids: ["old"], host: "old-sh", heldGeneration: "g5", heldSentAt: iso(40 * 86400_000), missing: true },
        ],
      },
    });
    expect(html).toContain("Senders (4) · some need a look");
    expect(html).toContain("Current: the copy taken here is its newest");
    expect(html).toContain("A newer copy has been incomplete for over an hour (4 of 9 parts)");
    expect(html).toContain("TRUNCATE");
    // After the Imports tab's stale days (default 7): a weekly sender is not flagged.
    expect(html).toContain("No copy sent for 9 days");
    expect(html).toContain("No copy in the index (the copy taken was sent 40 days ago)");
  });
});
