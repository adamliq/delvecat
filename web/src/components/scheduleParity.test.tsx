import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { SchedulePanel } from "./SchedulePanel";
import { ImportSchedulePanel } from "./ImportSchedulePanel";
import type { Schedule } from "../lib/schedule";
import type { BuildOptions } from "../lib/splunkBuild";

const options: BuildOptions = { parts: ["apps"], searchTimeout: 300, redact: "none", instance: "", instanceName: "" };
const build: Schedule = { enabled: true, cron: "37 2 * * *", search: '| delvecatbuild parts="apps" searchtimeout=300 redact=none', canWrite: true };
const shipped: Schedule = { enabled: false, cron: "7,22,37,52 * * * *", search: "| delvecatimport index=delvecat_exchange", canWrite: true };
const imports: Schedule = { ...shipped, enabled: true, cron: "37 * * * *", search: "| delvecatimport index=hub_x" };

const buildPanel = (initial: Schedule, initialImport?: Schedule | null) =>
  renderToStaticMarkup(<SchedulePanel options={options} role="" initial={initial} initialImport={initialImport} />);
const importPanel = (current: Schedule, more: { buildIndex?: string; importedIndexes?: string[] } = {}) =>
  renderToStaticMarkup(<MemoryRouter><ImportSchedulePanel role="master" onImported={() => undefined} initial={{ current }} {...more} /></MemoryRouter>);

describe("the build Schedule panel, like the scheduled import's", () => {
  it("has an anchor, and links to the setup steps", () => {
    const html = buildPanel(build);
    expect(html).toContain('id="build-schedule"');
    expect(html).toContain('href="#/help#master-slave"');
  });

  it("checks a cron expression typed by hand before it is saved", () => {
    const html = buildPanel({ ...build, cron: "every night" });
    expect(html).toMatch(/<p class="error small" id="build-schedule-problem" role="alert">Not a cron expression/);
    expect(html).toMatch(/aria-invalid="true" aria-describedby="build-schedule-problem"/);
    expect(html).toMatch(/<button type="submit" class="btn" disabled="">Update the schedule/);
    const fine = buildPanel({ ...build, cron: "5 */6 * * *" });
    expect(fine).not.toContain("Not a cron expression");
    expect(fine).toMatch(/<button type="submit" class="btn">Update the schedule/);
  });

  it("says when the scheduled import can start in the same minute", () => {
    expect(buildPanel(build, imports)).toContain("The scheduled import (every hour) can start in the same minute");
    expect(buildPanel(build, { ...imports, enabled: false })).not.toContain("can start in the same minute");
    expect(buildPanel({ ...build, cron: "17 2 * * *" }, imports)).not.toContain("can start in the same minute");
    expect(buildPanel(build, null)).not.toContain("can start in the same minute");
  });
});

describe("the scheduled import's index", () => {
  it("starts from the builds' index (or the stacks') until it is first saved", () => {
    expect(importPanel(shipped, { buildIndex: "hub_b" })).toContain('value="hub_b"');
    expect(importPanel(shipped, { importedIndexes: ["hub_i", "hub_i"] })).toContain('value="hub_i"');
    expect(importPanel(shipped)).toContain('value="delvecat_exchange"');
    // Saved once: what was saved stays.
    expect(importPanel(imports, { buildIndex: "hub_b" })).toContain('value="hub_x"');
    // Filled in: says so, and what the report itself names (it may have been saved so, then
    // turned off).
    expect(importPanel(shipped, { buildIndex: "hub_b" })).toContain("the report itself names <code>delvecat_exchange</code>");
    expect(importPanel(shipped)).not.toContain("the report itself names");
    expect(importPanel(imports, { buildIndex: "hub_b" })).not.toContain("the report itself names");
  });

  it("warns when builds refresh from another index", () => {
    const html = importPanel(imports, { buildIndex: "hub_b" });
    expect(html).toContain("Builds refresh the stacks imported from index <code>hub_b</code>");
    expect(importPanel(imports, { buildIndex: "hub_x" })).not.toContain("Builds refresh the stacks imported from index");
    expect(importPanel(imports)).not.toContain("Builds refresh the stacks imported from index");
  });

  it("links to the setup steps, and starts with a quiet live region", () => {
    const html = importPanel(imports);
    expect(html).toContain('href="/help#master-slave"');
    expect(html).toContain('<p class="visually-hidden" aria-live="polite"></p>');
  });
});
