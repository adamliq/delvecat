import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { isSensitive, matchesClass } from "./governance";
import { EntitySearch } from "./search";

const e = (id: string, classifications: { name: string; sensitive: boolean; derived: boolean }[]): Entity => ({
  id, type: "index", name: id, product: "splunk", instance: "i", governance: { classifications },
});

describe("governance helpers", () => {
  it("matches classification hierarchies", () => {
    expect(matchesClass("PII.IPAddress", "PII")).toBe(true);
    expect(matchesClass("PII", "PII")).toBe(true);
    expect(matchesClass("PIIX", "PII")).toBe(false);
    expect(matchesClass("anything", "")).toBe(true);
  });
  it("tells sensitive from derived and public data", () => {
    const direct = e("a", [{ name: "PII.Email", sensitive: true, derived: false }]);
    const derived = e("b", [{ name: "PII.Email", sensitive: true, derived: true }]);
    const pub = e("c", [{ name: "Public", sensitive: false, derived: false }]);
    expect([isSensitive(direct), isSensitive(derived), isSensitive(pub)]).toEqual([true, true, false]);
    const facets = new EntitySearch([direct, derived, pub]).query("").facets.sensitivity;
    expect(Object.fromEntries(facets)).toEqual({ sensitive: 1, "sensitive (derived)": 1 });
  });
});

describe("user reach", () => {
  it("is the union of the user's roles, with the roles it comes through", async () => {
    const { Catalog } = await import("./catalog");
    const { sensitiveAccess } = await import("./governance");
    const role = (name: string, ids: string[]) => ({
      id: `i:role:${name}`, type: "role" as const, name, product: "splunk" as const, instance: "i",
      governance: { sensitiveAccess: ids.map((id) => ({ id, classifications: ["PII"], how: "search", filtered: false })) },
    });
    const u = { id: "i:user:ada", type: "user" as const, name: "ada", product: "splunk" as const, instance: "i" };
    const c = new Catalog({
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
      entities: [role("a", ["i:index:x", "i:index:y"]), role("b", ["i:index:y"]), u],
      edges: [{ from: u.id, to: "i:role:a", type: "memberOf" }, { from: u.id, to: "i:role:b", type: "memberOf" }],
    });
    expect(sensitiveAccess(u, c).map((a) => [a.id, a.viaRoles])).toEqual([
      ["i:index:x", ["i:role:a"]],
      ["i:index:y", ["i:role:a", "i:role:b"]],
    ]);
    expect(sensitiveAccess(u)).toEqual([]); // without the catalog only stored data is read
  });

  it("reachesAnyOf agrees with the user's union, without building it", async () => {
    const { Catalog } = await import("./catalog");
    const { reachesAnyOf, sensitiveAccess } = await import("./governance");
    const role = (name: string, ids: string[]) => ({
      id: `i:role:${name}`, type: "role" as const, name, product: "splunk" as const, instance: "i",
      governance: { sensitiveAccess: ids.map((id) => ({ id, classifications: ["PII"], how: "search", filtered: false })) },
    });
    const u = { id: "i:user:ada", type: "user" as const, name: "ada", product: "splunk" as const, instance: "i" };
    const c = new Catalog({
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
      entities: [role("a", ["i:index:x"]), role("b", ["i:index:y"]), u],
      edges: [{ from: u.id, to: "i:role:b", type: "memberOf" }],
    });
    for (const ids of [new Set(["i:index:x"]), new Set(["i:index:y"]), new Set<string>()]) {
      const expected = sensitiveAccess(u, c).some((a) => ids.has(a.id));
      expect(reachesAnyOf(u, c, ids)).toBe(expected);
      expect(reachesAnyOf(c.byId.get("i:role:a")!, c, ids)).toBe(ids.has("i:index:x"));
    }
  });

  it("gives a user the widest access any of their roles has to a data store", async () => {
    const { Catalog } = await import("./catalog");
    const { sensitiveAccess } = await import("./governance");
    const role = (name: string, filtered: boolean, classifications: string[]) => ({
      id: `i:role:${name}`, type: "role" as const, name, product: "splunk" as const, instance: "i",
      governance: { sensitiveAccess: [{ id: "i:index:pii", classifications, how: "search", filtered }] },
    });
    const u = { id: "i:user:ada", type: "user" as const, name: "ada", product: "splunk" as const, instance: "i" };
    const c = new Catalog({
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
      // aaa sorts first and only searches through a search filter; zzz searches it all
      entities: [role("aaa", true, ["PII.Email"]), role("zzz", false, ["PII.Email", "PII.Phone"]), u],
      edges: [{ from: u.id, to: "i:role:zzz", type: "memberOf" }, { from: u.id, to: "i:role:aaa", type: "memberOf" }],
    });
    expect(sensitiveAccess(u, c)).toEqual([{
      id: "i:index:pii", classifications: ["PII.Email", "PII.Phone"], how: "search", filtered: false, viaRoles: ["i:role:aaa", "i:role:zzz"],
    }]);
    // the roles themselves are left as they are
    expect(sensitiveAccess(c.byId.get("i:role:aaa")!, c)).toEqual([{ id: "i:index:pii", classifications: ["PII.Email"], how: "search", filtered: true }]);
    // filtered only when every role reaching it is filtered
    const only = { ...u, id: "i:user:bob", name: "bob" };
    const c2 = new Catalog({ ...c.bundle, entities: [...c.bundle.entities, only], edges: [{ from: only.id, to: "i:role:aaa", type: "memberOf" }] });
    expect(sensitiveAccess(only, c2)[0]).toMatchObject({ filtered: true, viaRoles: ["i:role:aaa"] });
  });

  it("gives identity groups (SAML, LDAP) the reach of the roles they map to", async () => {
    const { Catalog } = await import("./catalog");
    const { sensitiveAccess } = await import("./governance");
    const role = {
      id: "i:role:soc", type: "role" as const, name: "soc", product: "splunk" as const, instance: "i",
      governance: { sensitiveAccess: [{ id: "i:index:x", classifications: ["PII"], how: "search", filtered: false }] },
    };
    const g = { id: "i:authGroup:saml:soc-analysts", type: "authGroup" as const, name: "saml:soc-analysts", product: "splunk" as const, instance: "i" };
    const c = new Catalog({
      schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
      entities: [role, g],
      edges: [{ from: g.id, to: role.id, type: "memberOf" }],
    });
    expect(sensitiveAccess(g, c).map((a) => [a.id, a.viaRoles])).toEqual([["i:index:x", ["i:role:soc"]]]);
  });
});

describe("sensitive data stores (Home and Governance count them alike)", () => {
  it("leaves fields out and counts every-role access among the stores only", async () => {
    const { governanceCounts, sensitiveStores } = await import("./governance");
    const pii = [{ name: "PII", sensitive: true, derived: false, how: "annotated" }];
    const open = { roles: [], filteredRoles: [], users: [], everyone: true };
    const x = (id: string, type: Entity["type"], governance: Record<string, unknown>): Entity => ({ id, type, name: id, product: "splunk", instance: "i", governance });
    const entities = [
      x("lk", "lookup", { classifications: pii, access: open }),
      x("idx", "index", { classifications: pii, access: { ...open, everyone: false } }),
      x("st", "sourcetype", { classifications: pii }),
      x("f", "field", { classifications: pii, access: open }), // a field: counted through its sourcetype
      x("m", "index", { classifications: pii, access: { ...open, masked: true } }),
      x("ss", "savedSearch", { classifications: pii, access: open }), // reads sensitive data, does not store it
      x("pub", "index", { classifications: [{ name: "Public", sensitive: false, derived: false, how: "annotated" }], access: open }),
    ];
    expect(sensitiveStores(entities).map((s) => s.id)).toEqual(["idx", "m", "lk", "st"]);
    expect(governanceCounts(entities)).toEqual({ sensitiveStores: 4, exposedToEveryone: 1 });
  });
});
