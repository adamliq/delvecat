import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { AccelerationPage } from "./AccelerationPage";
import { SchedulerPage } from "./SchedulerPage";

const demo = new Catalog(demoBundle());

function page(path: string, element: ReactElement): string {
  const state = { status: "ready" as const, catalog: demo, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>);
}

describe("Data model acceleration page", () => {
  it("shows the tiles, the models needing attention and the table", () => {
    const html = page("/acceleration", <AccelerationPage />);
    expect(html).toContain("Not accelerated but needed");
    expect(html).toContain("Accelerated and unused");
    expect(html).toContain("Total summary size");
    expect(html).toContain("Searches find nothing");
    expect(html).toContain("row-flag-critical");
    expect(html).toContain("ESCU - Brute Force Access Behavior Detected");
  });

  it("filters to one problem from the address", () => {
    const html = page("/acceleration?show=needed", <AccelerationPage />);
    expect(html).toContain("Show all");
    expect(html).not.toContain("Internal Server Logs");
  });
});

describe("Scheduler load page", () => {
  it("draws the minute chart with a summary and a table, and links searches", () => {
    const html = page("/scheduler?stack=acme", <SchedulerPage />);
    expect(html).toMatch(/role="img" aria-label="Searches starting in each minute of the hour on Acme search head: \d+ starts/); // the stack by its name, as the page shows it
    expect(html).toContain("Show as a table");
    expect(html).toContain("Busiest minute");
    expect(html).toContain("Skipped and failed runs");
    expect(html).toContain("Web - Hourly Status Summary");
    expect(html).toContain("/entity/acme%3AsavedSearch%3A");
  });
});
