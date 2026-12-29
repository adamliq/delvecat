import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "../lib/catalog";
import { indexAccess, roleAccessRows, stackMatrix, userAccessRows, userMatrix } from "../lib/indexAccess";
import { IndexAccessPanel } from "./IndexAccessPanel";
import { AccessMatrix } from "./AccessMatrix";

const e = (type: Entity["type"], name: string, properties: Record<string, unknown> = {}): Entity => ({
  id: `i:${type}:${name}`, type, name, product: "splunk", instance: "i", properties,
});
const bundle: CatalogBundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-01-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "Prod", kind: "splunkEnterprise" }],
  entities: [
    e("index", "web"), e("index", "hr"), e("index", "_audit"),
    e("role", "user", { srchIndexesAllowed: ["web"] }),
    e("role", "analyst", { srchIndexesAllowed: [], importedSrchIndexesAllowed: ["web"], srchFilter: "host=web*" }),
    e("role", "hr_reader", { srchIndexesAllowed: ["hr", "web"] }),
    e("role", "contractor", { importedSrchIndexesAllowed: ["web"], srchIndexesDisallowed: ["web"] }),
    e("user", "ann"), e("user", "bo"), e("user", "cy"),
  ],
  edges: [
    { from: "i:role:user", to: "i:index:web", type: "grantsAccess" },
    { from: "i:role:analyst", to: "i:role:user", type: "inherits" },
    { from: "i:role:analyst", to: "i:index:web", type: "grantsAccess" },
    { from: "i:role:hr_reader", to: "i:index:hr", type: "grantsAccess" },
    { from: "i:role:hr_reader", to: "i:index:web", type: "grantsAccess" },
    { from: "i:role:contractor", to: "i:role:user", type: "inherits" },
    { from: "i:user:ann", to: "i:role:analyst", type: "memberOf" },
    { from: "i:user:bo", to: "i:role:hr_reader", type: "memberOf" },
    { from: "i:user:bo", to: "i:role:contractor", type: "memberOf" },
    { from: "i:user:cy", to: "i:role:contractor", type: "memberOf" },
  ],
};
const c = new Catalog(bundle);

describe("who can search an index", () => {
  it("lists the roles granting it, inherited ones with why, the users through them and denials", () => {
    const a = indexAccess(c, c.byId.get("i:index:web")!);
    expect(a.roles.map((r) => [r.role.name, r.how, r.via.join(","), r.filtered])).toEqual([
      ["hr_reader", "direct", "", false],
      ["user", "direct", "", false],
      ["analyst", "inherited", "user", true],
      ["contractor", "denied", "", false],
    ]);
    // bo holds hr_reader (grants web) and contractor (denies it): the denial wins.
    expect(a.users.map((u) => [u.user.name, u.roles.join(",")])).toEqual([["ann", "analyst"]]);
    expect(a.deniedUsers.map((u) => [u.user.name, u.roles.join(",")])).toEqual([["bo", "contractor"]]);
    // An index nobody may search: no roles.
    expect(indexAccess(c, c.byId.get("i:index:_audit")!).roles).toEqual([]);
  });

  it("makes a users matrix: a role denying it wins over one granting it, as in Splunk", () => {
    const um = userMatrix(c, stackMatrix(c, "i"));
    expect(um.users.map((u) => u.name)).toEqual(["ann", "bo", "cy"]);
    expect(um.cells.get("i:user:bo")!.get("i:index:web")).toBe("denied");
    expect(um.via.get("i:user:bo")!.get("i:index:web")).toEqual(["contractor"]);
    expect(um.cells.get("i:user:bo")!.get("i:index:hr")).toBe("direct");
    expect(um.cells.get("i:user:cy")!.get("i:index:web")).toBe("denied");
    const rows = userAccessRows(um);
    expect(rows[0]).toEqual(["User", "Index", "Access", "Through roles"]);
    expect(rows).toContainEqual(["bo", "hr", "can search", "hr_reader"]);
    expect(rows).toContainEqual(["cy", "web", "denied", "contractor"]);
    expect(roleAccessRows(stackMatrix(c, "i"))).toContainEqual(["analyst", "web", "from an imported role", "user"]);
  });

  it("shows an Access block on an index page", () => {
    const html = renderToStaticMarkup(<MemoryRouter><IndexAccessPanel catalog={c} entity={c.byId.get("i:index:web")!} /></MemoryRouter>);
    expect(html).toContain("<h2>Access</h2>");
    expect(html.replace(/<[^>]+>/g, "")).toContain("3 roles and 1 user can search it; 1 role is denied it. 1 user holds a granting role but cannot search it");
    expect(html).toContain("Download CSV");
    expect(html).toContain("/graph?view=access&amp;astack=i&amp;aq=web");
    const none = renderToStaticMarkup(<MemoryRouter><IndexAccessPanel catalog={c} entity={c.byId.get("i:index:_audit")!} /></MemoryRouter>);
    expect(none).toContain("No role in the catalog can search this index");
  });

  it("the access matrix has a users view and a CSV download", () => {
    const roles = renderToStaticMarkup(<MemoryRouter initialEntries={["/graph?view=access"]}><AccessMatrix catalog={c} /></MemoryRouter>);
    expect(roles).toContain("4 roles × 2 indexes");
    expect(roles).toContain("Download CSV");
    const users = renderToStaticMarkup(<MemoryRouter initialEntries={["/graph?view=access&arows=users"]}><AccessMatrix catalog={c} /></MemoryRouter>);
    expect(users).toContain("3 users × 2 indexes");
    expect(users).toContain('aria-pressed="true" class="active" title="Users');
    expect(users).toContain("bo → web: denied by contractor");
    expect(users).toContain("bo → hr: can search it through hr_reader");
    expect(users).toContain("cy → web: denied by contractor");
  });
});
