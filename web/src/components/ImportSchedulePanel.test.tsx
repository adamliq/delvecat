import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ImportSchedulePanel, importPanelMode } from "./ImportSchedulePanel";
import type { Schedule } from "../lib/schedule";

const off: Schedule = { enabled: false, cron: "7,22,37,52 * * * *", search: "| delvecatimport index=delvecat_exchange", canWrite: true };
const on: Schedule = { ...off, enabled: true, cron: "37 * * * *", search: '| delvecatimport index=hub_x importnew=true importhosts="es-sh"', nextRun: "2026-12-29T10:37:00Z" };
const render = (role: "master" | "slave" | "" | undefined, current: Schedule | null, more: Partial<Parameters<typeof ImportSchedulePanel>[0]["initial"]> = {}) =>
  renderToStaticMarkup(<ImportSchedulePanel role={role} onImported={() => undefined} initial={{ current, ...more }} />);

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
});
