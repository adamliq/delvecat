import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SchedulePanel } from "./SchedulePanel";
import { lastBuildAt } from "../pages/BuildPage";
import type { Schedule } from "../lib/schedule";
import type { BuildOptions, BuildStatus } from "../lib/splunkBuild";

const options: BuildOptions = { parts: ["apps"], searchTimeout: 300, redact: "none", instance: "", instanceName: "" };
const on: Schedule = { enabled: true, cron: "17 2 * * *", search: '| delvecatbuild parts="apps" searchtimeout=300 redact=none', canWrite: true };
const render = (s: Schedule, lastRun?: string) => renderToStaticMarkup(<SchedulePanel options={options} role="" initial={s} lastRun={lastRun} />);
const ago = (days: number) => new Date(Date.now() - days * 86400_000).toISOString();

describe("an overdue scheduled build", () => {
  it("is flagged after three days without a daily build, and not before", () => {
    expect(render(on, ago(4))).toContain("No build has finished since");
    expect(render(on, ago(4))).toContain("expected every 1 day");
    expect(render(on, ago(2))).not.toContain("No build has finished since");
    expect(render({ ...on, enabled: false }, ago(9))).not.toContain("No build has finished since");
    expect(render(on, undefined)).not.toContain("No build has finished since");
  });

  it("is not flagged for a schedule turned on just now, however old the last build", () => {
    expect(render({ ...on, updated: ago(0.5) }, ago(5))).not.toContain("No build has finished since");
    expect(render({ ...on, updated: ago(4) }, ago(5))).toContain("No build has finished since");
  });

  it("offers the size limits only to a build that reads the index, kept as saved", () => {
    expect(render(on)).not.toContain("Size limits for copies");
    const html = renderToStaticMarkup(
      <SchedulePanel options={{ ...options, importIndex: "hub" }} role="" initial={{ ...on, search: `${on.search} importindex=hub maxparts=20000` }} />,
    );
    expect(html).toContain("Size limits for copies (set)");
    expect(html).toContain('value="20000"');
  });

  it("goes by the last build that ended, not one running or an import holding the status", () => {
    const done = { state: "done", sid: "s", user: "u", startedAt: "a", updatedAt: "2026-12-28T02:20:00Z", step: "", finishedAt: "2026-12-28T02:19:00Z" } as BuildStatus;
    expect(lastBuildAt(done)).toBe("2026-12-28T02:19:00Z");
    expect(lastBuildAt({ ...done, state: "running" })).toBeUndefined();
    expect(lastBuildAt({ ...done, state: "importing", finishedAt: undefined, last: done })).toBe("2026-12-28T02:19:00Z");
    expect(lastBuildAt({ ...done, state: "failed", finishedAt: undefined })).toBe("2026-12-28T02:20:00Z");
    expect(lastBuildAt(null)).toBeUndefined();
  });
});
