/** Home's instance cards and last build, and the Glossary and Domains pages for names in no catalog. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { compareOwners } from "../lib/glossaryFields";
import { LastBuild } from "../components/LastBuild";
import { DomainsPage } from "./DomainsPage";
import { GlossaryPage } from "./GlossaryPage";

function page(path: string, route: string, element: ReactElement, catalog: Catalog): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}>
      <MemoryRouter initialEntries={[path]}><Routes><Route path={route} element={element} /></Routes></MemoryRouter>
    </CatalogCtx.Provider>,
  );
}

const ent = (id: string, extra: Partial<Entity> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", ...extra } as Entity;
};
const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-29T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "acme", name: "Acme search head", kind: "splunkEnterprise" }, { id: "uba", name: "Acme UBA", kind: "splunkEnterprise" }],
  entities: [ent("acme:index:web", { annotations: { glossaryTerms: ["Undefined term"], domain: "Web" } })],
  edges: [],
  glossary: [{ term: "Storefront" }],
  ingestionReport: [
    { connector: "splunk.indexes", status: "ok", instance: "acme" },
    { connector: "splunk.indexes", status: "ok", instance: "uba" },
  ],
} as unknown as CatalogBundle;
const catalog = new Catalog(bundle);

describe("names in no catalog", () => {
  // Object rows note the page they were opened from.
  beforeEach(() => vi.stubGlobal("window", { location: { href: "http://localhost/", hash: "#/" } }));
  afterEach(() => vi.unstubAllGlobals());

  it("says a glossary term neither defined nor used is not found", () => {
    const html = page("/glossary/Nope", "/glossary/:term", <GlossaryPage />, catalog);
    expect(html).toContain("Not found");
    expect(html).not.toContain("used on objects");
    expect(html).toContain('href="/glossary"');
  });

  it("still shows a term used on objects but not defined, and a defined term no object uses", () => {
    expect(page("/glossary/Undefined%20term", "/glossary/:term", <GlossaryPage />, catalog)).toContain("used on objects but not defined");
    expect(page("/glossary/Storefront", "/glossary/:term", <GlossaryPage />, catalog)).not.toContain("Not found");
  });

  it("says a domain neither defined nor used is not found", () => {
    const html = page("/domains/Nope", "/domains/:name", <DomainsPage />, catalog);
    expect(html).toContain("Not found");
    expect(html).not.toContain("used on objects");
    expect(html).toContain('href="/domains"');
    expect(page("/domains/Web", "/domains/:name", <DomainsPage />, catalog)).toContain("used on objects but not defined");
  });
});

describe("glossary sorted by owner", () => {
  it("puts terms with an owner first, A to Z, and the unowned ones last", () => {
    const collator = new Intl.Collator();
    // Wrapped in objects: Array.sort puts bare undefined values last without asking the comparator.
    const terms = [{ owner: undefined }, { owner: "web-platform" }, { owner: undefined }, { owner: "network-engineering" }, { owner: "soc" }];
    expect(terms.sort((a, b) => compareOwners(a.owner, b.owner, collator)).map((t) => t.owner)).toEqual(["network-engineering", "soc", "web-platform", undefined, undefined]);
    // The old "~" fallback put them first.
    expect(collator.compare("~", "network-engineering")).toBeLessThan(0);
  });
});

describe("last build", () => {
  it("names each part's stack as the instance cards do", () => {
    const html = page("/", "/", <LastBuild bundle={bundle} />, catalog);
    expect(html).toContain("Acme search head");
    expect(html).toContain("Acme UBA");
    expect(html).toContain('title="acme"');
  });
});
