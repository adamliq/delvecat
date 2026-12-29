import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { CatalogCtx } from "./CatalogContext";
import { costBy, durationText, indexReadCost, namedIndexes, readCosts, searchCosts, secsPerDay, windowDays, workloadPools } from "./searchCost";
import { ShowbackTable, ShowbackTotals } from "../components/Showback";
import { UsagePanel } from "../components/UsagePanel";
import { CHECK_LINKS } from "./checkRules";
import { UNASSIGNED } from "./showback";
import { SearchCostView } from "../components/SearchCost";
import { DataSizePage } from "../pages/DataSizePage";
import { demoBundle } from "./demoCatalog.testutil";

const e = (type: Entity["type"], name: string, extra: Partial<Entity> = {}): Entity => ({
  id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra,
});
const ss = (name: string, secs: number, extra: Partial<Entity> = {}) =>
  e("savedSearch", name, { app: "secops", usage: { runs: 30, runtimeSecs: secs, runtimeWindow: "-30d" }, properties: { isScheduled: true }, ...extra });

const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-08T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities: [
    e("index", "web", { annotations: { domain: "Web" } }),
    e("index", "fw", { annotations: { domain: "Security" } }),
    e("index", "misc"),
    // 3,000 s in 30 days: 100 s a day, charged to its own annotation.
    ss("Owned", 3000, { annotations: { owners: ["soc"], domain: "Security" }, health: { status: "warning", checks: [{ check: "costlySpl", status: "warning", message: "m" }, { check: "runtime", status: "ok", message: "" }] }, properties: { isScheduled: true, workloadPool: "high_perf" } }),
    // 60 s a day, no annotation: split between web and misc.
    ss("Split", 1800),
    // Run by hand only: in the totals, not in the costliest scheduled list.
    ss("Report", 900, { properties: { isScheduled: false } }),
    ss("Unmeasured", 0, { usage: { runs: 3 } }),
    e("app", "secops", { usage: { adhocRuntimeSecs: 7200, runtimeWindow: "-30d" } }),
    e("adhocSearch", "adhoc-1", { app: "search", usage: { runs: 4, runtimeSecs: 300, runtimeWindow: "-30d" } }),
  ],
  edges: [
    { from: "i:savedSearch:Owned", to: "i:index:fw", type: "reads" },
    { from: "i:savedSearch:Split", to: "i:index:web", type: "reads" },
    { from: "i:savedSearch:Split", to: "i:index:misc", type: "reads" },
    { from: "i:adhocSearch:adhoc-1", to: "i:index:web", type: "reads" },
  ],
};

describe("search cost", () => {
  it("reads windows and per-day figures", () => {
    expect(windowDays("-30d")).toBe(30);
    expect(windowDays("-24h")).toBe(1);
    expect(windowDays("-2w")).toBe(14);
    expect(windowDays("-1mon")).toBe(30);
    expect(windowDays(undefined)).toBe(30);
    // Every Splunk unit, long forms too; an unknown unit falls back to the default.
    expect(windowDays("-1y")).toBe(365);
    expect(windowDays("-2q")).toBe(182);
    expect(windowDays("-86400s")).toBe(1);
    expect(windowDays("-1440m")).toBe(1);
    expect(windowDays("-7days")).toBe(7);
    expect(windowDays("-3fortnights")).toBe(30);
    expect(windowDays("-7d@d")).toBe(7);
    expect(secsPerDay(bundle.entities[3])).toBe(100);
    expect(durationText(42)).toBe("42 s");
    expect(durationText(720)).toBe("12 min");
    expect(durationText(3 * 3600 + 1440)).toBe("3.4 h");
  });

  it("lists the costliest searches with what reads and what fixes them", () => {
    const c = new Catalog(bundle);
    const costs = searchCosts(c);
    expect(costs.map((x) => x.e.name)).toEqual(["Owned", "Split", "Report"]);
    expect(costs[0].findings).toEqual([{ check: "costlySpl", status: "warning" }]);
    expect(costs[0].perRun).toBe(100);
    expect(costs[1].indexes.map((i) => i.name).sort()).toEqual(["misc", "web"]);
    expect(workloadPools(costs)).toEqual([{ pool: "high_perf", searches: 1, perDay: 100 }]);
  });

  it("charges by owner team (else the app), domain (else split by indexes read) and app", () => {
    const c = new Catalog(bundle);
    const owner = costBy(c, "owner");
    expect(owner.map((r) => [r.name, r.saved, !!r.fromApp])).toEqual([["soc", 100, false], ["secops", 90, true]]);
    const domain = Object.fromEntries(costBy(c, "domain").map((r) => [r.name, r]));
    expect(domain.Security.saved).toBe(100);
    expect(domain.Security.estimated).toBe(false);
    expect(domain.Web.saved).toBe(30);
    expect(domain.Web.estimated).toBe(true);
    // Report reads nothing named; Split's half on misc: Unassigned, last.
    expect(domain[UNASSIGNED].saved).toBe(60);
    expect(costBy(c, "domain").at(-1)!.name).toBe(UNASSIGNED);
    const app = costBy(c, "app");
    expect(app[0]).toMatchObject({ name: "secops", saved: 190, adhoc: 240, searches: 3 });
  });

  it("splits each search's time among the indexes it reads", () => {
    const c = new Catalog(bundle);
    expect(indexReadCost(c, "i:index:fw")).toEqual({ perDay: 100, searches: 1 });
    // Split's 60 s halved, plus the ad-hoc object's 10 s a day.
    expect(indexReadCost(c, "i:index:web")).toEqual({ perDay: 40, searches: 2 });
    expect(readCosts(c).get("i:index:misc")!.perDay).toBe(30);
  });

  it("counts a wildcard search only toward the indexes it names, as the look-back check", () => {
    expect(namedIndexes('index=* OR index="Web" index IN (fw, "misc") index=web*')).toEqual({ named: new Set(["web", "fw", "misc"]), wild: true });
    expect(namedIndexes("index=fw | stats count")).toEqual({ named: new Set(["fw"]), wild: false });
    const wild: CatalogBundle = {
      ...bundle,
      entities: [
        ...bundle.entities,
        // index=* plus index=fw: lineage reads all three, only fw counts.
        ss("Star", 3000, { properties: { isScheduled: true, search: "index=* OR index=fw | stats count" } }),
        // index=* alone: no index named, so no index's read cost and Unassigned by domain.
        ss("All", 3000, { properties: { isScheduled: true, search: "index=* | stats count" } }),
        // A macro hiding index=*: reads every ordinary index of the stack, names none.
        ss("Macro", 3000, { properties: { isScheduled: true, search: "`everything` | stats count" } }),
      ],
      edges: [
        ...bundle.edges,
        ...["Star", "All", "Macro"].flatMap((n) => ["web", "fw", "misc"].map((ix) => ({ from: `i:savedSearch:${n}`, to: `i:index:${ix}`, type: "reads" as const }))),
      ],
    };
    const c = new Catalog(wild);
    const costs = Object.fromEntries(searchCosts(c).map((x) => [x.e.name, x.indexes.map((i) => i.name)]));
    expect(costs.Star).toEqual(["fw"]);
    expect(costs.All).toEqual([]);
    expect(costs.Macro).toEqual([]);
    // Split still reads web and misc: two of three ordinary indexes, no wildcard.
    expect(costs.Split.sort()).toEqual(["misc", "web"]);
    expect(indexReadCost(c, "i:index:fw")).toEqual({ perDay: 200, searches: 2 });
    expect(indexReadCost(c, "i:index:web")).toEqual({ perDay: 40, searches: 2 });
    const domain = Object.fromEntries(costBy(c, "domain").map((r) => [r.name, r.saved]));
    expect(domain.Security).toBe(200);
    expect(domain[UNASSIGNED]).toBe(260);
  });

  it("beside the showback, a search with no owner team is Unassigned, with its ≈ mark", () => {
    const c = new Catalog(bundle);
    expect(costBy(c, "owner", { appFallback: false }).map((r) => [r.name, r.saved])).toEqual([["soc", 100], [UNASSIGNED, 90]]);
    const time = new Map(costBy(c, "domain", { appFallback: false }).map((r) => [r.name, { secs: r.saved, estimated: r.estimated }]));
    const row = (name: string) => ({ name, diskMB: 1, licenceMBPerDay: 1, perDay: 1, stored: 1, indexes: 1, estimated: false });
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ShowbackTable, { rows: [row("Security"), row("Web")], by: "domain", searchTime: time })));
    expect(html).toContain("Search hours a day");
    expect(html).toContain("≈ 30 s");
    expect(html).toContain(">2 min<");
  });

  it("a domain whose searches cost time but which owns no measured index still shows it", () => {
    const c = new Catalog({ ...bundle, entities: bundle.entities.filter((x) => x.type !== "index"), edges: [] });
    const state = { status: "ready" as const, catalog: c, search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const html = renderToStaticMarkup(createElement(CatalogCtx.Provider, { value: ctx }, createElement(MemoryRouter, null, createElement(ShowbackTotals, { catalog: c, by: "domain", names: new Set(["Security"]) }))));
    expect(html).toContain("Search time a day");
    expect(html).not.toContain("License a day");
  });

  it("shows ad-hoc, dashboard panel and app search time a day on their pages", () => {
    const c = new Catalog({
      ...bundle,
      entities: [...bundle.entities, e("dashboard", "soc", { app: "secops", usage: { panelSearchRuns: 10, panelRuntimeSecs: 3600, runtimeWindow: "-30d" } })],
    });
    const state = { status: "ready" as const, catalog: c, search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const show = (id: string) => renderToStaticMarkup(createElement(CatalogCtx.Provider, { value: ctx }, createElement(MemoryRouter, null, createElement(UsagePanel, { entity: c.byId.get(id)! }))));
    expect(show("i:adhocSearch:adhoc-1")).toContain("10 s a day");
    expect(show("i:dashboard:soc")).toContain("Panel search time");
    expect(show("i:dashboard:soc")).toContain("2 min a day");
    expect(show("i:app:secops")).toContain("4 min a day");
  });

  it("the Test library links the run time check's searches here", () => {
    expect(CHECK_LINKS.runtime.to).toBe("/datasize?tab=cost");
  });

  it("renders the Search cost tab, with links to the findings", () => {
    const c = new Catalog(bundle);
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(SearchCostView, { catalog: c, by: "app", setBy: () => undefined })));
    expect(html).toContain("Ad-hoc and dashboards");
    expect(html).toContain("/health?check=costlySpl&amp;object=i%3AsavedSearch%3AOwned");
    expect(html).toContain("high_perf");
    expect(html).not.toContain(">Report<");
    const none = new Catalog({ ...bundle, entities: bundle.entities.filter((x) => x.type === "index") });
    expect(renderToStaticMarkup(createElement(MemoryRouter, null, createElement(SearchCostView, { catalog: none, by: "owner", setBy: () => undefined })))).toContain("No search time is measured");
  });

  it("the Data size page opens the tab from the address, on the demo catalog too", () => {
    const demo = new Catalog(demoBundle());
    const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const html = renderToStaticMarkup(createElement(CatalogCtx.Provider, { value: ctx }, createElement(MemoryRouter, { initialEntries: ["/datasize?tab=cost&charge=app"] }, createElement(DataSizePage))));
    expect(html).toContain('aria-label="Search cost"');
    expect(html).toContain('aria-selected="true"');
  });
});
