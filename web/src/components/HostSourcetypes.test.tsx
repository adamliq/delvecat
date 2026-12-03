import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { HostSourcetypes } from "./HostSourcetypes";

const ent = (id: string, observed: Record<string, unknown> = {}): Entity => {
  const [instance, type, name] = id.split(":");
  return { id, instance, type, name, product: "splunk", properties: { observed } } as unknown as Entity;
};
const hosts = Array.from({ length: 30 }, (_, i) => ent(`s:host:web${String(i).padStart(2, "0")}`, { eventCount: 100 - i }));
const catalog = new Catalog({
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "s", kind: "splunkEnterprise" }],
  entities: [ent("s:sourcetype:access_combined", { hostCount: 4000, window: "-7d" }), ent("s:index:web"), ...hosts],
  edges: hosts.map((h) => ({ from: h.id, to: "s:sourcetype:access_combined", type: "feeds" })),
} as unknown as CatalogBundle);
const html = (id: string) =>
  renderToStaticMarkup(<MemoryRouter><HostSourcetypes catalog={catalog} entity={catalog.byId.get(id)!} onAll={() => {}} /></MemoryRouter>);
const text = (h: string) => h.replace(/<[^>]+>/g, "");

describe("HostSourcetypes", () => {
  it("counts every host that sent a sourcetype and lists the busiest linked ones", () => {
    const h = html("s:sourcetype:access_combined");
    expect(text(h)).toContain("Hosts sending it (4,000)");
    expect(text(h)).toContain("in the inventory window (-7d)");
    expect(text(h)).toContain("The 30 that sent the most events are linked");
    const links = [...h.matchAll(/<a [^>]*>([^<]+)<\/a>/g)].map((m) => m[1]);
    expect(links).toHaveLength(25);
    expect(links.slice(0, 2)).toEqual(["web00", "web01"]);
    expect(text(h)).toContain("all 30 linked hosts");
  });

  it("lists a host's sourcetypes", () => {
    const h = html("s:host:web03");
    expect(text(h)).toContain("Sourcetypes it sends (1)");
    expect(h).toContain(">access_combined</a>");
  });

  it("shows nothing for other objects", () => {
    expect(html("s:index:web")).toBe("");
  });
});
