import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { Instance } from "../generated/catalog";
import { ExchangeStatus } from "../components/ExchangeStatus";
import { ExchangeAccess } from "../components/ExchangeAccess";
import { exchangeStatus, IMPORT_SCHEDULE_LINK, IMPORTED_STACKS_LINK } from "./exchangeStatus";
import type { ImportCheck } from "./importSchedule";
import type { Schedule } from "./schedule";

const NOW = Date.parse("2026-12-29T12:00:00Z");
const daysAgo = (d: number) => new Date(NOW - d * 86400000).toISOString();
const own: Instance = { id: "hub", name: "Hub", kind: "splunkEnterprise", properties: { delvecatRole: "master" } };
const sh2: Instance = { id: "sh2", name: "Search head 2", kind: "splunkEnterprise", imported: { at: daysAgo(0), sentAt: daysAgo(10), index: "delvecat_exchange", host: "sh2-host" } };
const fresh: Instance = { id: "es", name: "ES", kind: "splunkEnterprise", imported: { at: daysAgo(1), sentAt: daysAgo(1), index: "delvecat_exchange", host: "es" } };
const schedule: Schedule = { enabled: true, cron: "7,22,37,52 * * * *", search: "| delvecatimport index=delvecat_exchange", updated: daysAgo(30), canWrite: true };
const failed: ImportCheck = { state: "failed", message: "index not searchable.", finishedAt: new Date(NOW - 5 * 60000).toISOString(), failuresInRow: 4, failingSince: daysAgo(1) };

describe("the exchange at a glance", () => {
  it("names the imported stacks whose copy is old, measured from when it was sent", () => {
    const [l, ...rest] = exchangeStatus({ instances: [own, sh2, fresh], staleDays: 7, now: NOW, index: "delvecat_exchange" });
    expect(rest).toEqual([]);
    expect(l).toMatchObject({ id: "stale", tone: "warning", to: IMPORTED_STACKS_LINK });
    expect(l.text).toBe("1 imported stack has not been refreshed for over 7 days (Search head 2): no newer copy came to index delvecat_exchange");
    expect(exchangeStatus({ instances: [own, sh2], staleDays: 14, now: NOW })).toEqual([]);
  });

  it("says when the scheduled import keeps failing, critical from three in a row", () => {
    const lines = exchangeStatus({ instances: [own], schedule, check: failed, staleDays: 7, now: NOW });
    expect(lines.map((l) => [l.id, l.tone, l.to])).toEqual([["failing", "critical", IMPORT_SCHEDULE_LINK]]);
    expect(lines[0].text).toMatch(/^The scheduled import has failed 4 checks in a row since .+: index not searchable$/);
    const once = exchangeStatus({ instances: [own], schedule, check: { ...failed, failuresInRow: 1 }, staleDays: 7, now: NOW });
    expect(once[0]).toMatchObject({ tone: "warning", text: "The scheduled import failed its last check: index not searchable" });
    // Off: a failed Check now is the panel's business.
    expect(exchangeStatus({ instances: [own], schedule: { ...schedule, enabled: false }, check: failed, staleDays: 7, now: NOW })).toEqual([]);
  });

  it("says when it has stopped running", () => {
    const old: ImportCheck = { state: "nothing", message: "nothing new", finishedAt: daysAgo(1) };
    const [l] = exchangeStatus({ instances: [own], schedule, check: old, staleDays: 7, now: NOW });
    expect(l).toMatchObject({ id: "overdue", tone: "warning" });
    expect(l.text).toContain("expected every 15 minutes");
    // Saved just now: not late yet.
    expect(exchangeStatus({ instances: [own], schedule: { ...schedule, updated: new Date(NOW - 60000).toISOString() }, check: old, staleDays: 7, now: NOW })).toEqual([]);
  });

  it("is shown on Home only when there is something to say", () => {
    const html = (instances: Instance[], initial = { schedule, check: failed }) =>
      renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ExchangeStatus, { instances, initial })));
    const shown = html([own, sh2]);
    expect(shown).toContain("status-critical");
    expect(shown).toContain('href="/build?section=build-import-schedule"');
    expect(shown).toContain('href="/build?tab=imports&amp;section=build-transfer"');
    // Not a master: the schedule is not judged, and nothing else is old.
    expect(html([{ ...own, properties: {} }])).toBe("");
  });
});

describe("the roles that can search the exchange index, in the import panels", () => {
  const bundle = {
    instances: [own, sh2],
    entities: [
      { id: "hub:role:power", type: "role", name: "power", instance: "hub", properties: { srchIndexesAllowed: ["*"] } },
      { id: "hub:role:admin", type: "role", name: "admin", instance: "hub", properties: { srchIndexesAllowed: ["*", "_*"] } },
    ],
  } as unknown as Parameters<typeof ExchangeAccess>[0]["bundle"];

  it("warns of a role beyond admins and publishers, and says how to keep it out", () => {
    const html = renderToStaticMarkup(createElement(ExchangeAccess, { index: "delvecat_exchange", bundle }));
    expect(html).toContain("status-warning");
    expect(html).toContain("<code>power</code> (through *)");
    expect(html).toContain("leading underscore");
    expect(html).toContain("as the last build read them");
    expect(html).toContain("Check the roles now");
  });

  it("names only the expected roles for an underscore index, and roles read now win", () => {
    const html = renderToStaticMarkup(createElement(ExchangeAccess, { index: "_delvecat_exchange", bundle, canRead: false }));
    expect(html).toContain("On this search head, only admin can search index <code>_delvecat_exchange</code>");
    expect(html).toContain("These are this search head&#x27;s roles only");
    expect(html).not.toContain("Check the roles now");
    const now = renderToStaticMarkup(createElement(ExchangeAccess, {
      index: "delvecat_exchange", bundle,
      initialNow: [{ name: "delvecat_publisher", allowed: ["delvecat_exchange"], importedAllowed: [], disallowed: [], importedDisallowed: [] }],
    }));
    expect(now).toContain("only delvecat_publisher can search");
    expect(now).toContain("as Splunk has them now");
    const none = renderToStaticMarkup(createElement(ExchangeAccess, { index: "delvecat_exchange", bundle: { instances: [own], entities: [] } }));
    expect(none).toContain("is not known");
  });
});
