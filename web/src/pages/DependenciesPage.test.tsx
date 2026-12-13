import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { DependenciesPage } from "./DependenciesPage";

const ent = (id: string, props: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties: props } as unknown as Entity;
};
const SPL = "index=web sourcetype=access_combined status>=500 | stats count by host | where count > 10";
const catalog = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [ent("s:macro:m1"), ent("s:macro:m2"), ent("s:index:web"), ent("s:savedSearch:a", { search: SPL }), ent("s:savedSearch:b", { search: SPL })],
  edges: [
    { from: "s:macro:m1", to: "s:macro:m2", type: "uses" }, { from: "s:macro:m2", to: "s:macro:m1", type: "uses" },
    { from: "s:savedSearch:a", to: "s:index:web", type: "reads" }, { from: "s:savedSearch:b", to: "s:index:web", type: "reads" },
    { from: "s:savedSearch:a", to: "s:macro:m1", type: "uses" },
  ],
} as unknown as CatalogBundle);

function page(path: string): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}><DependenciesPage /></MemoryRouter></CatalogCtx.Provider>)
    .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
}

describe("Dependency analysis page", () => {
  it("lists loops, the most relied on, near-duplicates and what two share", () => {
    expect(page("/dependencies")).toMatch(/Definitions that call each other 1 .*m1 → m2 → m1/);
    expect(page("/dependencies?view=relied")).toContain("web");
    expect(page("/dependencies?view=duplicates")).toMatch(/1 group, 1 of them with the very same SPL/);
    const common = page("/dependencies?view=common&a=s%3AsavedSearch%3Aa&b=s%3AsavedSearch%3Ab");
    expect(common).toMatch(/Both depend on \(1\).*web/);
  });
});
