/** Insights, Stacks, Compare, Governance, Changes and Testing: choices kept to what the page offers. */
import { describe, expect, it } from "vitest";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import type { BuildChanges } from "../lib/changes";
import { changedRow, removedSince } from "./ChangesPage";
import { ComparePage } from "./ComparePage";
import { GovernancePage } from "./GovernancePage";
import { InsightsPage } from "./InsightsPage";
import { StacksPage } from "./StacksPage";
import { clampSeconds } from "./TestingPage";

function page(path: string, element: ReactElement, catalog: Catalog): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(
    <CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{element}</MemoryRouter></CatalogCtx.Provider>,
  );
}

const ent = (id: string, extra: Partial<Entity> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", ...extra } as Entity;
};
const catalogOf = (entities: Entity[], extra: Partial<CatalogBundle> = {}) => new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-11-29T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "A", kind: "splunkEnterprise" }], entities, edges: [], ...extra,
} as unknown as CatalogBundle);

/** The option a select shows as chosen (the first one when none is marked). */
const selectedOf = (html: string, select: number) => {
  const block = html.split("<select")[select + 1].split("</select>")[0];
  return /<option[^>]*selected=""[^>]*value="([^"]*)"|<option value="([^"]*)"[^>]*selected=""/.exec(block)?.slice(1).find(Boolean)
    ?? /<option value="([^"]*)"/.exec(block)?.[1];
};

describe("pages keep to the choices they offer", () => {
  it("Insights groups by app when ?by=instance has only one stack to offer", () => {
    const c = catalogOf([ent("a:index:main", { app: "search" })]);
    const html = page("/insights?by=instance", <InsightsPage />, c);
    expect(html).not.toContain('value="instance"');
    expect(html).toContain("<th>App</th>");
    expect(page("/insights?by=nonsense", <InsightsPage />, c)).toContain("<th>App</th>");
    expect(page("/insights?by=type", <InsightsPage />, c)).toContain("<th>Type</th>");
  });

  it("Stacks says how many Splunk stacks there are, and links Build only inside Splunk", () => {
    const html = page("/stacks", <StacksPage />, catalogOf([]));
    expect(html).toContain("This catalog has one Splunk stack.");
    expect(html).not.toContain('href="/build"');
    expect(html).toContain("delvecat-ingest merge");
  });

  it("Compare picks only schemas, and a B other than A", () => {
    const c = catalogOf(
      [ent("a:sourcetype:one"), ent("a:sourcetype:two"), ent("a:field:one/x"), ent("a:field:two/y"), ent("a:index:main")],
      { edges: [{ from: "a:sourcetype:one", to: "a:field:one/x", type: "contains" }, { from: "a:sourcetype:two", to: "a:field:two/y", type: "contains" }] } as Partial<CatalogBundle>,
    );
    // An index is no schema; with only A given, B is the other one (not A again); an unknown show is ignored.
    const html = page("/compare?a=a:sourcetype:two&b=a:index:main&show=bogus", <ComparePage />, c);
    expect(html).not.toContain("Comparing needs at least two");
    expect(selectedOf(html, 0)).toBe("a:sourcetype:two");
    expect(selectedOf(html, 1)).toBe("a:sourcetype:one");
    expect(html).toContain('aria-pressed="true">All');
    const onlyA = page("/compare?a=a:sourcetype:one", <ComparePage />, c);
    expect([selectedOf(onlyA, 0), selectedOf(onlyA, 1)]).toEqual(["a:sourcetype:one", "a:sourcetype:two"]);
  });

  it("Governance hides the no-access dot from screen readers and names it instead", () => {
    const pii = { governance: { classifications: [{ name: "PII", sensitive: true, derived: false, how: "annotated" }], access: { roles: ["a:role:x"], filteredRoles: [], users: [], everyone: false } } };
    const reach = (id: string) => ({ governance: { sensitiveAccess: [{ id, classifications: ["PII"], how: "search" }] } });
    const c = catalogOf([
      ent("a:index:one", pii as Partial<Entity>), ent("a:index:two", pii as Partial<Entity>),
      ent("a:role:x", reach("a:index:one") as Partial<Entity>), ent("a:role:y", reach("a:index:two") as Partial<Entity>),
    ]);
    const html = page("/governance", <GovernancePage />, c);
    expect(html).toContain('<span aria-hidden="true">·</span><span class="visually-hidden">no access</span>');
    expect(html).not.toContain('aria-label="no access"');
  });
});

describe("changes and testing helpers", () => {
  it("names an object gone since from the newest build that removed it", () => {
    const build = (removed: BuildChanges["removed"]): BuildChanges => ({ generatedAt: "", previousGeneratedAt: "", added: [], modified: [], removed, details: {} });
    const builds = [build([{ id: "a:macro:m", type: "macro", name: "m (new)" }]), build([{ id: "a:macro:m", type: "macro", name: "m (old)" }, { id: "a:lookup:l", type: "lookup", name: "l" }])];
    expect([...removedSince(builds, 2).values()].map((r) => r.name)).toEqual(["m (new)", "l"]);
    expect(removedSince(builds, 0).size).toBe(0);
    const c = catalogOf([]);
    expect(changedRow(c, builds, 1, "a:lookup:l")).toEqual({ id: "a:lookup:l", type: "lookup", name: "l" }); // older build not looked at
    expect(changedRow(c, builds, 2, "a:lookup:l").name).toBe("l");
  });

  it("keeps the wait between 2 and 30 seconds", () => {
    expect(["1", "0", "999", "15", "", "abc", "7.6"].map(clampSeconds)).toEqual([2, 2, 30, 15, 10, 10, 8]);
  });
});
