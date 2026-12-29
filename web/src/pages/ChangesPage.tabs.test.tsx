import { afterEach, describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { CatalogCtx } from "../lib/CatalogContext";
import { FollowedPanel } from "../components/FollowedPanel";
import { follow, resetFollowForTests } from "../lib/follow";
import { ChangesPage } from "./ChangesPage";

const ent = (id: string, extra: Record<string, unknown> = {}) => {
  const [instance, type, ...rest] = id.split(":");
  return { id, type, name: rest.join(":"), instance, product: "splunk", ...extra };
};
const catalog = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [
    ent("s:forwarder:uf1", { properties: { version: "9.4.0" } }),
    ent("s:sourcetype:web"),
    ent("s:field:web/status", { properties: { sourcetype: "web", field: "status", numeric: true, observed: {} } }),
    ent("s:savedSearch:a", { lineage: { fields: { source: "events", used: [{ name: "product_id", how: ["select"] }] } } }),
  ],
  edges: [{ from: "s:savedSearch:a", to: "s:sourcetype:web", type: "reads" }],
  changes: {
    previousGeneratedAt: "2026-11-24T00:00:00Z", added: [], modified: ["s:forwarder:uf1"],
    removed: [{ id: "s:field:web/product_id", type: "field", name: "web/product_id", sampled: true }],
    details: { "s:forwarder:uf1": [{ key: "properties.version", before: "9.2.1", after: "9.4.0" }] },
  },
} as unknown as CatalogBundle);

function render(node: React.ReactNode, path = "/"): string {
  const state = { status: "ready" as const, catalog, search: {} as never, origin: "test" };
  const ctx = { state, full: state, scope: "", setScope: () => undefined, openFiles: async () => undefined, reload: async () => undefined };
  return renderToStaticMarkup(<CatalogCtx.Provider value={ctx}><MemoryRouter initialEntries={[path]}>{node}</MemoryRouter></CatalogCtx.Provider>)
    .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
}

afterEach(() => resetFollowForTests());

describe("Changes page tabs", () => {
  it("offers Objects, Platform and Schemas", () => {
    expect(render(<ChangesPage />, "/changes")).toMatch(/Objects Platform Schemas .*Modified \(1\)/);
  });
  it("sums up platform changes as a change window report", () => {
    const html = render(<ChangesPage />, "/changes?tab=platform");
    expect(html).toContain("Print change window report");
    expect(html).toMatch(/9\.2\.1 → 9\.4\.0 : 1 forwarder/);
  });
  it("marks a removed field searches still read", () => {
    const html = render(<ChangesPage />, "/changes?tab=schemas");
    expect(html).toContain("breaks 1 search");
    expect(html).toContain("product_id");
  });
});

describe("Home Followed panel", () => {
  it("invites following when nothing is followed", () => {
    expect(render(<FollowedPanel catalog={catalog} />)).toContain("Follow an object, a domain or a data product");
  });
  it("shows what changed for a followed object since the build before", () => {
    follow("s:forwarder:uf1", catalog);
    const html = render(<FollowedPanel catalog={catalog} />);
    expect(html).toMatch(/Followed \(1\)/);
    expect(html).toMatch(/Modified \(1\)/);
    expect(html).toContain("Export follow list");
  });
});
