import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { dataFlow } from "../lib/dataFlow";
import { sizeTree, valueText, type Measure } from "../lib/dataSize";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { topology } from "../lib/deploymentTopology";
import { ComparePage } from "../pages/ComparePage";
import { DeploymentPage } from "../pages/DeploymentPage";
import { DataSizeView } from "./DataSizeView";

const demo = new Catalog(demoBundle());

function page(path: string, element: ReactElement): string {
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>);
}

const none = () => undefined;
const flows = dataFlow(demo).indexes;
const sizes = (measure: Measure) => page("/datasize", <DataSizeView catalog={demo} flows={flows} setFocus={none} measure={measure} setMeasure={none} internal={false} setInternal={none} />);

describe("Data size at Everything", () => {
  it("gives the total in the measure chosen, not the disk total", () => {
    for (const m of ["disk", "licence", "daily", "stored"] as Measure[]) {
      const total = valueText(sizeTree(demo, m, { flows }).value, m);
      expect(sizes(m)).toContain(`<span class="muted small"> · ${total}`);
    }
  });

  it("gives shares that add up to 100% though stacks share a cluster", () => {
    const html = sizes("disk");
    const table = html.slice(html.indexOf('class="mini-table size-table"'));
    const shares = [...table.matchAll(/<td class="num">([\d.]+)%<\/td>/g)].map((m) => Number(m[1]));
    expect(shares.length).toBeGreaterThan(1);
    expect(shares.reduce((a, b) => a + b, 0)).toBeGreaterThan(98);
    expect(shares.reduce((a, b) => a + b, 0)).toBeLessThan(102);
  });
});

describe("Deployment clients", () => {
  it("counts a machine that is a client of two deployment servers once", () => {
    const servers = topology(demo);
    const names = servers.flatMap((s) => s.clients.map((c) => c.name));
    const machines = new Set(names).size;
    expect(names.length).toBeGreaterThan(machines); // uf-eu-01 under acme-ds and acme-ds-eu
    expect(page("/deployment", <DeploymentPage />)).toContain(`<span class="chip">${machines} clients</span>`);
  });
});

describe("Compare schemas", () => {
  it("names the stack of each data model when there are several", () => {
    const html = page("/compare?mode=many", <ComparePage />);
    const group = html.slice(html.indexOf('<optgroup label="Data models">'));
    const opts = [...group.slice(0, group.indexOf("</optgroup>")).matchAll(/<option [^>]*>([^<]+)<\/option>/g)].map((m) => m[1]);
    expect(opts.length).toBeGreaterThan(1);
    expect(opts.every((o) => / \([^)]+\)$/.test(o))).toBe(true);
    expect(new Set(opts).size).toBe(opts.length);
  });

  it("does not compare a schema with itself when the address names it twice", () => {
    const id = "acme:sourcetype:acme:app";
    const html = page(`/compare?a=${encodeURIComponent(id)}&b=${encodeURIComponent(id)}`, <ComparePage />);
    // Chosen in A's list only: B is another schema.
    expect(html.split(`<option value="${id}" selected=""`).length - 1).toBe(1);
    expect(html).not.toContain('<span class="tile-num">100%</span><span class="tile-label">of field names are shared');
  });
});
