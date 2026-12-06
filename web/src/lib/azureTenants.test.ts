import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { EntitySearch, FACETS } from "./search";
import { csvRows, parseTenantCsv, tenantSignature, tenantStore, withTenantNames, type AzureTenantName } from "./azureTenants";

const A = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const B = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const C = "11111111-2222-3333-4444-555555555555";

const saved = (text: string): AzureTenantName[] =>
  parseTenantCsv(text).tenants.map((t) => ({ ...t, by: "admin", at: "2026-12-06T00:00:00Z" }));

describe("reading the CSV", () => {
  it("reads quoted values, CR LF, semicolons and tabs", () => {
    expect(csvRows('a,"b, ""c"""\r\nd;e\n\nf\tg')).toEqual([["a", 'b, "c"'], ["d", "e"], ["f", "g"]]);
  });

  it("reads rows without a header: id, then name", () => {
    const r = parseTenantCsv(`${A},Contoso production\n${B.toUpperCase()},"Fabrikam, test"\n{${C}},Lab`);
    expect(r.problems).toEqual([]);
    expect(r.tenants).toEqual([
      { _key: `aztenant-${A}`, kind: "azureTenantName", tenantId: A, name: "Contoso production" },
      { _key: `aztenant-${B}`, kind: "azureTenantName", tenantId: B, name: "Fabrikam, test" },
      { _key: `aztenant-${C}`, kind: "azureTenantName", tenantId: C, name: "Lab" },
    ]);
  });

  it("finds the columns by header in any order, and reads no other column", () => {
    const r = parseTenantCsv(`Display Name,Owner,Tenant ID\nContoso,ops team,${A}`);
    expect(r.tenants).toEqual([{ _key: `aztenant-${A}`, kind: "azureTenantName", tenantId: A, name: "Contoso" }]);
    expect(JSON.stringify(r)).not.toContain("ops team");
    expect(parseTenantCsv("foo,bar\nx,y").problems[0]).toMatch(/no tenant id and tenant name columns/);
  });

  it("reports rows it cannot read, and keeps the last of a tenant named twice", () => {
    const r = parseTenantCsv(`tenant_id,tenant_name\nnot-a-guid,X\n${A},\n${A},One\n${A},Two`);
    expect(r.tenants.map((t) => t.name)).toEqual(["Two"]);
    expect(r.problems).toEqual([
      'Line 2: "not-a-guid" is not a tenant id (a GUID).',
      `Line 3: tenant ${A} has no name.`,
      `Line 5: tenant ${A} is named twice; the last name is kept.`,
    ]);
  });

  it("keeps no email address, key or secret, and no formula", () => {
    const r = parseTenantCsv(`${A},owner admin@contoso.com\n${B},=HYPERLINK("x")`);
    expect(r.tenants.map((t) => t.name)).toEqual(['HYPERLINK("x")']);
    expect(r.problems[0]).toMatch(/email address/);
    expect(JSON.stringify(r)).not.toContain("admin@");
    for (const bad of [`${A},x\nclient_secret,abc`, `${A},Endpoint=sb://x/;SharedAccessKey=abc`, `tenant_id,tenant_name,password\n${A},x,p`]) {
      const s = parseTenantCsv(bad);
      expect(s.tenants).toEqual([]);
      expect(s.problems[0]).toMatch(/key, secret or password/);
    }
  });
});

describe("in the catalog", () => {
  const tenant = (id: string): Entity => ({
    id: `azureTenant:${id}`, type: "azureTenant", name: id, displayName: `Azure tenant ${id}`, instance: "acme", product: "splunk",
    properties: { tenantId: id },
  } as Entity);
  const input = { id: "acme:input:mscs_azure_event_hub://prod", type: "input", name: "mscs_azure_event_hub://prod", instance: "acme", product: "splunk" } as Entity;
  const bundle = (): CatalogBundle => withContentKey({
    schemaVersion: "0.2",
    generatedAt: "2026-12-06T00:00:00Z",
    instances: [{ id: "acme", name: "Acme", kind: "splunkEnterprise" }],
    entities: [input, tenant(A), tenant(B)],
    edges: [{ from: input.id, to: `azureTenant:${A}`, type: "uses" }],
  } as never, "g1:abc");

  it("names the tenants it has, found by name, and leaves the rest", () => {
    const names = saved(`${A},Contoso production\n${C},Not in the catalog`);
    const b = withTenantNames(bundle(), names);
    expect(contentKey(b)).toBe(`g1:abc:tn${tenantSignature(names)}`);
    const t = b.entities.find((e) => e.id === `azureTenant:${A}`)!;
    expect(t.displayName).toBe("Contoso production (Azure tenant)");
    expect(t.properties).toMatchObject({ tenantId: A, tenantName: "Contoso production", tenantNameImportedBy: "admin" });
    expect(b.entities.find((e) => e.id === `azureTenant:${B}`)!.displayName).toBe(`Azure tenant ${B}`);
    expect(b.entities).toHaveLength(3);
    // The input still uses it, now shown by name.
    const c = new Catalog(b);
    expect(c.edgesFrom(input.id).map((x) => c.byId.get(x.to)?.displayName)).toEqual(["Contoso production (Azure tenant)"]);
    const s = new EntitySearch(b.entities, { type: FACETS.type });
    expect(s.query("contoso").results.map((e) => e.id)).toEqual([`azureTenant:${A}`]);
  });

  it("replaces names added before and takes them away when removed", () => {
    const once = withTenantNames(bundle(), saved(`${A},Old`));
    const again = withTenantNames(once, saved(`${A},New`));
    expect(again.entities.find((e) => e.id === `azureTenant:${A}`)!.displayName).toBe("New (Azure tenant)");
    const none = withTenantNames(again, []);
    const t = none.entities.find((e) => e.id === `azureTenant:${A}`)!;
    expect(t.displayName).toBe(`Azure tenant ${A}`);
    expect(t.properties).toEqual({ tenantId: A });
    const plain = bundle();
    expect(withTenantNames(plain, [])).toBe(plain);
  });
});

describe("kept in the Splunk app", () => {
  it("saves id and name only, in the app's own collection, and removes only tenant names", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "admin" } }] }));
      return new Response("[]");
    };
    const store = tenantStore(fetchFn);
    await store.save(parseTenantCsv(`${A},Contoso`).tenants);
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(post.url).toContain("/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/batch_save");
    const docs = JSON.parse(String(post.init!.body)) as Record<string, unknown>[];
    expect(Object.keys(docs[0]).sort()).toEqual(["_key", "at", "by", "kind", "name", "tenantId"]);
    await expect(store.remove("azdiag-x")).rejects.toThrow(/Not an imported tenant name/);
    await store.remove(`aztenant-${A}`);
    expect(calls.at(-1)!.init?.method).toBe("DELETE");
  });
});
