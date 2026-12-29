import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import { dataFlow } from "./dataFlow";
import { demoBundle } from "./demoCatalog.testutil";
import { showback, totalOf, UNASSIGNED } from "./showback";
import { ShowbackTable, ShowbackTotals } from "../components/Showback";
import { CatalogCtx } from "./CatalogContext";
import { DataSizePage } from "../pages/DataSizePage";

const e = (type: Entity["type"], name: string, extra: Partial<Entity> = {}): Entity => ({
  id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", ...extra,
});
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-08T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities: [
    e("index", "web", { annotations: { domain: "Web", owners: ["web-team", "sre"] }, properties: { observed: { currentDBSizeMB: 1000, licenseMBPerDay: 100, totalEventCount: 5000 } } }),
    e("index", "main", { properties: { observed: { currentDBSizeMB: 400, licenseMBPerDay: 40, totalEventCount: 100 } } }),
    e("sourcetype", "fw", { annotations: { domain: "Security", owners: ["soc"] } }),
    e("sourcetype", "misc"),
  ],
  edges: [],
};

describe("showback", () => {
  it("totals by domain and owner, with an Unassigned bucket last", () => {
    const c = new Catalog(bundle);
    const flows = dataFlow(c).indexes;
    const byDomain = showback(c, flows, "domain");
    expect(byDomain.map((r) => r.name)).toEqual(["Web", UNASSIGNED]);
    expect(byDomain[0]).toMatchObject({ diskMB: 1000, licenceMBPerDay: 100, indexes: 1, estimated: false });
    expect(byDomain[1]).toMatchObject({ diskMB: 400, licenceMBPerDay: 40 });
    // Two owners split the index evenly.
    const byOwner = showback(c, flows, "owner");
    expect(byOwner.find((r) => r.name === "sre")!.licenceMBPerDay).toBe(50);
    expect(totalOf(byOwner, new Set(["sre", "web-team"]))!.licenceMBPerDay).toBe(100);
  });

  it("splits an unannotated index among its sourcetypes by their share of events", () => {
    const c = new Catalog({ ...bundle, edges: [
      { from: "i:sourcetype:fw", to: "i:index:main", type: "feeds" },
      { from: "i:sourcetype:misc", to: "i:index:main", type: "feeds" },
    ] });
    const flows = dataFlow(c).indexes;
    const main = flows.find((f) => f.index.name === "main")!;
    main.sourcetypes.find((s) => s.st.name === "fw")!.perDay = 3;
    main.sourcetypes.find((s) => s.st.name === "misc")!.perDay = 1;
    const rows = showback(c, flows, "domain");
    const sec = rows.find((r) => r.name === "Security")!;
    expect(sec.licenceMBPerDay).toBeCloseTo(30);
    expect(sec.estimated).toBe(true);
    expect(rows.find((r) => r.name === UNASSIGNED)!.licenceMBPerDay).toBeCloseTo(10);
  });

  it("counts the demo's annotated indexes by domain, product and owner, and offers a CSV", () => {
    const demo = new Catalog(demoBundle());
    const flows = dataFlow(demo).indexes;
    const names = showback(demo, flows, "domain").map((r) => r.name);
    expect(names).toContain("Security");
    expect(names[names.length - 1]).toBe(UNASSIGNED);
    expect(showback(demo, flows, "product").map((r) => r.name)).toContain("Storefront Analytics");
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(ShowbackTable, { rows: showback(demo, flows, "owner"), by: "owner" })));
    expect(html).toContain("Owner team");
    expect(html).toContain("Download CSV");
  });

  it("Data size groups by domain on request, and a domain page shows its totals", () => {
    const demo = new Catalog(demoBundle());
    const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const at = (path: string) => renderToStaticMarkup(createElement(CatalogCtx.Provider, { value: ctx }, createElement(MemoryRouter, { initialEntries: [path] }, createElement(DataSizePage))));
    const grouped = at("/datasize?group=domain");
    expect(grouped).toContain('aria-label="Showback"');
    expect(grouped).toContain("Download CSV");
    expect(grouped).not.toContain("size-svg");
    // An unknown grouping is the map.
    expect(at("/datasize?group=bogus")).not.toContain('aria-label="Showback"');
    const totals = renderToStaticMarkup(createElement(ShowbackTotals, { catalog: demo, by: "domain", names: new Set(["Security", "Detection Engineering"]) }));
    expect(totals).toContain("<h2>Data size</h2>");
    expect(totals).toContain("License a day");
  });
});
