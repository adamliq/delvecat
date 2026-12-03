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
