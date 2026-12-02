import { describe, expect, it } from "vitest";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { accessMatrix, indexMatches } from "./accessMatrix";

describe("indexMatches", () => {
  it("reads * as every index not starting with _", () => {
    expect(indexMatches("*", "main")).toBe(true);
    expect(indexMatches("*", "_internal")).toBe(false);
    expect(indexMatches("_*", "_internal")).toBe(true);
    expect(indexMatches("web*", "web_proxy")).toBe(true);
    expect(indexMatches("web*", "firewall")).toBe(false);
  });
});

describe("accessMatrix on the demo catalog", () => {
  const catalog = new Catalog(demoBundle());
  const m = accessMatrix(catalog, "acme");
  const cell = (role: string, index: string) => m.cells.get(`acme:role:${role}`)?.get(`acme:index:${index}`);
  it("tells a role's own grants from the ones it imports", () => {
    expect(cell("acme_soc", "firewall")).toBe("direct");
    expect(cell("acme_soc", "main")).toBe("inherited");
    expect(m.via.get("acme:role:acme_soc")?.get("acme:index:main")).toContain("user");
  });
  it("has a cell for every role-to-index access link of the catalog", () => {
    let links = 0, cells = 0;
    for (const r of m.roles) {
      links += catalog.edgesFrom(r.id).filter((x) => x.type === "grantsAccess" && catalog.byId.get(x.to)?.type === "index").length;
      cells += [...(m.cells.get(r.id)?.values() ?? [])].filter((c) => c !== "denied").length;
    }
    expect(cells).toBe(links);
    expect(links).toBeGreaterThan(0);
  });
  it("puts the roles that reach most first", () => {
    const reach = (id: string) => [...(m.cells.get(id)?.values() ?? [])].filter((c) => c !== "denied").length;
    expect(reach(m.roles[0].id)).toBeGreaterThanOrEqual(reach(m.roles[m.roles.length - 1].id));
  });
});
