import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { demoBundle } from "../lib/demoCatalog.testutil";
import { HelpPage } from "./HelpPage";

describe("Help: setting up a master and slaves", () => {
  it("has numbered steps for each side and for checking it, under the anchor the panels link to", () => {
    const state = { status: "ready" as const, catalog: new Catalog(demoBundle()), search: {} as never, origin: "test" };
    const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
    const html = renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={["/help"]}><HelpPage /></MemoryRouter></CatalogCtx.Provider>);
    const at = html.indexOf('id="help-master-slave"');
    expect(at).toBeGreaterThan(0);
    const section = html.slice(at, html.indexOf("</section>", at));
    expect(section).toContain("Setting up a master and slaves");
    for (const h of ["On the master", "On each slave", "Checking it works"]) expect(section).toContain(`<h3>${h}</h3>`);
    expect(section.match(/<ol>/g)?.length).toBe(3);
    expect(section).toContain("Forward that index to the master");
  });
});
