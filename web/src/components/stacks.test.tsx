import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { stacksBundle } from "../lib/stacksCatalog.testutil";
import { StacksPage } from "../pages/StacksPage";
import { OtherStacks } from "./OtherStacks";

const stacks = new Catalog(stacksBundle);

function page(path: string, element: ReactElement, catalog = stacks): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

describe("knowledge objects compared between stacks", () => {
  it("lists what differs between two stacks, with the parts and how many of each", () => {
    const html = page("/stacks?a=prod&b=dr", <StacksPage />);
    expect(html).toContain("Settings differ <span class=\"muted\">(1)</span>");
    expect(html).toContain("Only on Prod <span class=\"muted\">(1)</span>");
    expect(html).toContain("Only on DR <span class=\"muted\">(1)</span>");
    expect(html).toContain("Settings differ: alert, display; enabled on Prod only; sharing or roles differ");
    expect(html).not.toContain("main"); // indexes are not compared by settings
  });

  it("shows another state on request", () => {
    const html = page("/stacks?a=prod&b=dr&show=onlyB", <StacksPage />);
    expect(html).toMatch(/<h2>Only on DR <span class="muted">\(1\)<\/span><\/h2>/);
    expect(html).toContain(">web<");
  });

  it("says how to get a second stack when the catalog has one", () => {
    const html = page("/stacks", <StacksPage />, new Catalog({ ...demoBundle(), instances: demoBundle().instances.slice(0, 1) }));
    expect(html).toContain("This catalog has one stack");
  });

  it("tells, on an object's page, how its copies on other stacks compare", () => {
    const entity = stacks.byId.get("prod:savedSearch:search/Errors")!;
    const html = page("/entity/x", <OtherStacks catalog={stacks} entity={entity} />);
    expect(html).toContain("On other stacks");
    expect(html).toContain("Settings differ: alert, display; enabled on one only; sharing or roles differ");
    expect(html).toContain("Not on Dev.");
    // Not compared by settings (an index): nothing shown.
    expect(page("/entity/y", <OtherStacks catalog={stacks} entity={stacks.byId.get("prod:index:main")!} />)).toBe("");
  });
});
