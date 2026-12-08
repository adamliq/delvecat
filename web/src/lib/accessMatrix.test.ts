import { describe, expect, it } from "vitest";
import { Catalog } from "./catalog";
import { demoBundle } from "./demoCatalog.testutil";
import { accessMatrix, filterMatrix, indexMatches, type AccessMatrix } from "./accessMatrix";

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
  // A pattern grants matching indexes on every stack (the merge links them all); the
  // matrix is one stack's.
  it("has a cell for every role-to-index access link of the stack", () => {
    let links = 0, cells = 0;
    for (const r of m.roles) {
      links += catalog.edgesFrom(r.id).filter((x) => x.type === "grantsAccess" && catalog.byId.get(x.to)?.type === "index" && catalog.byId.get(x.to)?.instance === "acme").length;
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

describe("filterMatrix", () => {
  const catalog = new Catalog(demoBundle());
  const m = accessMatrix(catalog, "acme");
  // The filter as it was written first (quadratic): the fast one must agree.
  const naive = (mx: AccessMatrix, q: string, internal: boolean) => {
    const needle = q.trim().toLowerCase();
    const roles = mx.roles.filter((r) => !needle || r.name.toLowerCase().includes(needle) || mx.indexes.some((ix) => ix.name.toLowerCase().includes(needle) && mx.cells.get(r.id)?.has(ix.id)));
    const indexes = mx.indexes.filter((ix) => (internal || !ix.name.startsWith("_")) && (!needle || ix.name.toLowerCase().includes(needle) || roles.some((r) => r.name.toLowerCase().includes(needle) && mx.cells.get(r.id)?.has(ix.id))));
    const count = (id: string) => [...(mx.cells.get(id)?.entries() ?? [])].filter(([ix, c]) => c !== "denied" && (internal || !ix.includes(":index:_"))).length;
    return { roles: roles.map((r) => r.id), indexes: indexes.map((ix) => ix.id), counts: roles.map((r) => count(r.id)) };
  };
  it.each(["", "soc", "MAIN", "fire", "_", "admin", "zzz"])("matches the plain filter for %j", (q) => {
    for (const internal of [false, true]) {
      const f = filterMatrix(m, q, internal);
      expect({ roles: f.roles.map((r) => r.id), indexes: f.indexes.map((ix) => ix.id), counts: f.roles.map((r) => f.counts.get(r.id)) }).toEqual(naive(m, q, internal));
    }
  });
});
