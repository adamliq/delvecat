import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { indexReaders, readRolesNow, rolesFromCatalog, type RoleIndexes } from "./exchangeAccess";

const role = (name: string, allowed: string[], more: Partial<RoleIndexes> = {}): RoleIndexes =>
  ({ name, allowed, importedAllowed: [], disallowed: [], importedDisallowed: [], ...more });

describe("who can search the exchange index", () => {
  const roles = [
    role("admin", ["*", "_*"]),
    role("delvecat_publisher", ["delvecat_exchange"]),
    role("power", ["*"]),
    role("analyst", ["main"], { importedAllowed: ["delve*"] }),
    role("auditor", ["*"], { disallowed: ["delvecat_*"] }),
    role("user", ["main"]),
  ];

  it("lists every role whose patterns cover it, those beyond admins and publishers first", () => {
    const r = indexReaders(roles, "delvecat_exchange");
    expect(r.map((x) => x.role)).toEqual(["analyst", "power", "admin", "delvecat_publisher"]);
    expect(r.find((x) => x.role === "analyst")).toMatchObject({ pattern: "delve*", inherited: true, unexpected: true });
    expect(r.find((x) => x.role === "power")).toMatchObject({ pattern: "*", inherited: false, unexpected: true });
    expect(r.find((x) => x.role === "delvecat_publisher")?.unexpected).toBe(false);
  });

  it("leaves out a role that disallows it, and one granted * for an underscore index", () => {
    expect(indexReaders(roles, "delvecat_exchange").some((x) => x.role === "auditor")).toBe(false);
    // "*" covers no index starting with "_": only admin (granted "_*") and those naming it.
    expect(indexReaders(roles, "_delvecat_exchange").map((x) => x.role)).toEqual(["admin"]);
  });

  it("reads the roles of the stacks built here from the catalog", () => {
    const ent = (instance: string, name: string, properties: Record<string, unknown>) =>
      ({ id: `${instance}:role:${name}`, type: "role", name, instance, properties }) as unknown as Entity;
    const got = rolesFromCatalog([
      ent("hub", "power", { srchIndexesAllowed: ["*"], importedSrchIndexesAllowed: ["main"] }),
      ent("sh2", "power", { srchIndexesAllowed: ["*"] }), // an imported stack's: its own indexes
    ], new Set(["hub"]));
    expect(got).toEqual([{ name: "power", allowed: ["*"], importedAllowed: ["main"], disallowed: [], importedDisallowed: [] }]);
  });

  it("reads them now with the viewer's session, GET only, keeping index settings alone", async () => {
    const calls: [string, RequestInit | undefined][] = [];
    const ok = async (u: string, i?: RequestInit) => {
      calls.push([u, i]);
      return new Response(JSON.stringify({ entry: [
        { name: "power", content: { srchIndexesAllowed: ["*"], imported_srchIndexesAllowed: "main;summary", capabilities: ["x"], srchFilter: "secret" } },
        { content: {} },
      ] }), { status: 200 });
    };
    expect(await readRolesNow(ok)).toEqual([{ name: "power", allowed: ["*"], importedAllowed: ["main", "summary"], disallowed: [], importedDisallowed: [] }]);
    expect(calls[0][0]).toContain("/services/authorization/roles?output_mode=json&count=0");
    expect(calls[0][1]?.method ?? "GET").toBe("GET");
    expect(calls[0][1]?.credentials).toBe("same-origin");
    expect(await readRolesNow(async () => new Response("", { status: 403 }))).toBeNull();
    await expect(readRolesNow(async () => new Response("", { status: 500 }))).rejects.toThrow("HTTP 500");
  });
});
