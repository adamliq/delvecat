import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { CoveragePage } from "../pages/CoveragePage";
import { DataFlowPage } from "../pages/DataFlowPage";
import { DataSizePage } from "../pages/DataSizePage";
import { SchemasPage } from "../pages/SchemasPage";
import { findMatches } from "./EntityPicker";
import { AccessMatrix } from "./AccessMatrix";
import { dataFlow, overviewIndexes } from "../lib/dataFlow";

const demo = new Catalog(demoBundle());

function page(path: string, element: ReactElement, catalog = demo): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

describe("pages with a bad value in the address", () => {
  it("Data size: an unknown measure is disk size", () => {
    const html = page("/datasize?by=foo", <DataSizePage />);
    expect(html).toContain('aria-pressed="true" class="active" title="Size of the index on disk now');
  });
  it("Schemas: a CIM minimum that is not a number is no minimum", () => {
    const plain = page("/schemas", <SchemasPage />);
    const bad = page("/schemas?cim=abc&shared=abc", <SchemasPage />);
    expect(bad).not.toContain("No sourcetypes match");
    expect(bad).toBe(plain);
  });
  it("Coverage: an unknown view still shows the heading while the reference data loads", () => {
    const html = page("/coverage?show=xyz", <CoveragePage />);
    expect(html).toContain("<h1>Detection coverage</h1>");
    expect(html).toContain('role="status"');
  });
  it("Data flow: an unknown view shows the index list, in a labelled tab panel", () => {
    const html = page("/dataflow?view=zzz", <DataFlowPage />);
    expect(html).toContain('id="dataflow-tab-indexes" type="button" role="tab" aria-selected="true"');
    expect(html).toContain('role="tabpanel" aria-labelledby="dataflow-tab-indexes"');
    expect(html).toContain("dataflow-table");
  });
});

describe("graph pages keep their filters in the address", () => {
  const indexes = (n: number) => `${n.toLocaleString()} of`;
  it("Schemas: an unknown network mode is the default one", () => {
    expect(page("/schemas?mode=bogus", <SchemasPage />)).toBe(page("/schemas", <SchemasPage />));
  });
  it("Data flow: the overview's problem chips each list their own kind", () => {
    const { unread, empty } = overviewIndexes(dataFlow(demo));
    const u = page("/dataflow?view=indexes&problems=unread", <DataFlowPage />);
    expect(u).toContain(indexes(unread.length));
    expect(u).toContain("nobody reads it");
    expect(page("/dataflow?view=indexes&problems=empty", <DataFlowPage />)).toContain(indexes(empty.length));
  });
  it("Data flow: a Used box lists the indexes that kind of reader reads", () => {
    const own = overviewIndexes(dataFlow(demo)).own.filter((i) => i.readers.has("dashboards"));
    const html = page("/dataflow?view=indexes&reader=dashboards", <DataFlowPage />);
    expect(html).toContain(indexes(own.length));
    expect(html).toContain("Read by");
  });
  it("Data flow: the forwarding tables scroll in their own box", () => {
    const html = page("/dataflow?view=forwarding", <DataFlowPage />);
    expect(html.match(/<div class="table-wrap"><table class="mini-table">/g)?.length ?? 0).toBeGreaterThanOrEqual(1);
    expect(html).not.toMatch(/<\/h2><table class="mini-table">/);
  });
  it("Role × index access: stack, search and internal indexes come from the address", () => {
    const html = page("/graph?view=access&astack=acme-stg&aq=web&ainternal=1", <AccessMatrix catalog={demo} />);
    expect(html).toContain('value="web"');
    expect(html).toMatch(/<option value="acme-stg" selected="">/);
    expect(html).toMatch(/type="checkbox" checked=""/);
  });
});

describe("findMatches", () => {
  const pool = ["web01", "web02", "db01", "WEB03"];
  const names = pool.map((n) => n.toLowerCase());
  it("needs two letters and stops at the limit, in pool order", () => {
    expect(findMatches(pool, names, "w")).toEqual([]);
    expect(findMatches(pool, names, "web")).toEqual(["web01", "web02", "WEB03"]);
    expect(findMatches(pool, names, "web", 2)).toEqual(["web01", "web02"]);
    expect(findMatches(pool, names, "01")).toEqual(["web01", "db01"]);
  });
});
