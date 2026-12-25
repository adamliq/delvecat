/** Command pages for names nothing runs, and REST exposure counts that follow every filter. */
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { counts, exposureRows, filterRows, REST_TYPE, WEB_TYPE } from "../lib/restExposure";
import { CommandPage } from "./CommandPage";
import { RestExposurePage } from "./RestExposurePage";

function page(path: string, element: ReactElement, catalog: Catalog): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

const catalogOf = (entities: Entity[]) => new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-11-29T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }], entities, edges: [],
} as unknown as CatalogBundle);

const commandPage = (name: string, c: Catalog) =>
  page(`/commands/${name}`, <Routes><Route path="/commands/:name" element={<CommandPage />} /></Routes>, c);

describe("command page", () => {
  const c = catalogOf([{ id: "a:savedSearch:s", instance: "a", type: "savedSearch", name: "s", product: "splunk", lineage: { commands: ["stats"] } } as Entity]);

  it("does not call an unknown name a built-in command, nor offer an empty Browse link", () => {
    const html = commandPage("nosuchcmd", c);
    expect(html).not.toContain("Built-in Splunk command");
    expect(html).toContain("No search or custom command in the catalog has this name.");
    expect(html).not.toContain("Open these in Browse");
  });

  it("names a known risky command built-in without pointing at searches that are not there", () => {
    const html = commandPage("delete", c);
    expect(html).toContain("Built-in Splunk command.");
    expect(html).toContain("Risky:");
    expect(html).not.toContain("searches below");
    expect(html).not.toContain("Open these in Browse");
    expect(commandPage("stats", c)).toContain("Open these in Browse");
  });
});

describe("REST exposure status line", () => {
  const bundle = demoBundle();
  const c = new Catalog(bundle);
  const line = (html: string) => /role="status">([^<]*(?:<!-- -->[^<]*)*)</.exec(html)?.[1].replace(/<!-- -->/g, "") ?? "";

  it("counts the definitions and rules of the rows the Match and Method filters keep", () => {
    const n = counts(filterRows(exposureRows(bundle), { status: "exact" }));
    expect(line(page("/rest-exposure?status=exact", <RestExposurePage />, c)))
      .toContain(`${n.definitions} REST definition${n.definitions === 1 ? "" : "s"} · ${n.rules} Web rule${n.rules === 1 ? "" : "s"}`);
    const all = bundle.entities.filter((e) => e.type === REST_TYPE).length + bundle.entities.filter((e) => e.type === WEB_TYPE).length;
    expect(n.definitions + n.rules).toBeLessThan(all);
  });
});
