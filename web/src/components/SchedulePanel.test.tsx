import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { roleNotice, SchedulePanel } from "./SchedulePanel";
import type { Schedule } from "../lib/schedule";
import type { BuildOptions } from "../lib/splunkBuild";

const options: BuildOptions = { parts: ["apps"], searchTimeout: 300, redact: "none", instance: "", instanceName: "" };
const off: Schedule = { enabled: false, cron: "17 2 * * *", search: "| delvecatbuild", canWrite: true };
const on: Schedule = { ...off, enabled: true, search: '| delvecatbuild parts="apps" searchtimeout=300 redact=none' };
const sending: Schedule = { ...on, search: `${on.search} send=true | collect index=hub_x` };
const render = (role: "master" | "slave" | "" | undefined, initial: Schedule | null) =>
  renderToStaticMarkup(<SchedulePanel options={options} role={role} initial={initial} />);
const ticked = (html: string) => /<input type="checkbox" checked=""/.test(html);

describe("SchedulePanel", () => {
  it("tells a slave when the master will not hear from it", () => {
    expect(roleNotice("slave", off, false)).toBe("slaveOff");
    expect(roleNotice("slave", on, false)).toBe("slaveNoSend");
    expect(roleNotice("slave", sending, true)).toBeNull();
    const html = render("slave", off);
    expect(html).toContain("the master hears from it only when it sends its catalog");
    expect(render("slave", on)).toContain("the scheduled build does not send its catalog");
    expect(render("slave", sending)).not.toContain("Slave</strong>");
  });

  it("ticks Then send for a slave turning the schedule on, and keeps what was saved otherwise", () => {
    expect(ticked(render("slave", off))).toBe(true);
    expect(ticked(render("slave", on))).toBe(false);
    expect(ticked(render("master", off))).toBe(false);
    expect(ticked(render("", off))).toBe(false);
    expect(ticked(render("master", sending))).toBe(true);
  });

  it("warns a master that sends its own catalog", () => {
    expect(roleNotice("master", off, true)).toBe("masterSends");
    expect(roleNotice("master", sending, false)).toBe("masterSends");
    expect(roleNotice("master", on, false)).toBeNull();
    expect(roleNotice("", sending, true)).toBeNull();
    expect(roleNotice(undefined, off, false)).toBeNull();
    expect(render("master", sending)).toContain("A master does not usually send its");
    expect(render("master", on)).not.toContain("A master does not usually send");
  });

  it("says master, not main stack", () => {
    const html = render("slave", sending);
    expect(html).toContain("For the master to import");
    expect(html).not.toContain("main stack");
  });

  it("flags a saved search the page did not write", () => {
    expect(render("", { ...on, search: "| delvecatbuild | outputlookup x" })).toContain("not one this page writes");
    expect(render("", on)).not.toContain("not one this page writes");
    expect(render("", { ...off, search: "| makeresults" })).not.toContain("not one this page writes");
  });

  it("sends only when the catalog changed, relays what is ticked, and shows the last send", () => {
    const relaying: Schedule = { ...on, search: `${on.search} relay="es" keepalive=5 send=true | collect index=hub_x` };
    const last = { generation: "x20261120T030000Z-0123456789ab", sentAt: "2026-11-20T03:00:00Z", index: "hub_x", instances: ["hub"], parts: 2, unchangedAt: "2026-11-21T03:00:00Z", unchangedRuns: 2 };
    const html = renderToStaticMarkup(
      <SchedulePanel options={options} role="slave" initial={relaying} imported={[{ id: "es", name: "ES stack" }, { id: "soc", name: "SOC" }]} initialLastSent={last} />,
    );
    expect(html).toContain("How it sends");
    expect(html).toMatch(/value="5"/);
    expect(html).toMatch(/<input type="checkbox" checked=""[^>]*\/> ES stack/);
    expect(html).not.toMatch(/<input type="checkbox" checked=""[^>]*\/> SOC/);
    expect(html).toContain("Sent last");
    expect(html).toContain("found nothing changed and sent nothing (2 builds in a row)");
    expect(html).toContain("Verify it is in the index");
    expect(render("", on)).not.toContain("How it sends");
  });
});
