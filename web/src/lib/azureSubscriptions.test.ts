import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { EntitySearch, FACETS } from "./search";
import { parseSubscriptionCsv, subscriptionSignature, subscriptionStore, withSubscriptionNames, type AzureSubscriptionName } from "./azureSubscriptions";
import { withTenantNames } from "./azureTenants";

const A = "9a8b7c6d-1111-2222-3333-444455556666";
const B = "7a6b5c4d-2222-3333-4444-555566667777";
const C = "11111111-2222-3333-4444-555555555555";

const saved = (text: string): AzureSubscriptionName[] =>
  parseSubscriptionCsv(text).subscriptions.map((t) => ({ ...t, by: "admin", at: "2026-12-14T00:00:00Z" }));

describe("reading the CSV", () => {
  it("reads rows without a header: id, then name", () => {
    const r = parseSubscriptionCsv(`${A},Contoso production\n${B.toUpperCase()},"Contoso, test"\n{${C}},Lab`);
    expect(r.problems).toEqual([]);
    expect(r.subscriptions).toEqual([
      { _key: `azsub-${A}`, kind: "azureSubscriptionName", subscriptionId: A, name: "Contoso production" },
      { _key: `azsub-${B}`, kind: "azureSubscriptionName", subscriptionId: B, name: "Contoso, test" },
      { _key: `azsub-${C}`, kind: "azureSubscriptionName", subscriptionId: C, name: "Lab" },
    ]);
  });

  it("reads the Azure portal's subscription export, and no other column", () => {
    const r = parseSubscriptionCsv(`Subscription name,Subscription ID,My role,Current cost,Secure score\nContoso production,${A},Owner,$1200,72%`);
    expect(r.subscriptions).toEqual([{ _key: `azsub-${A}`, kind: "azureSubscriptionName", subscriptionId: A, name: "Contoso production" }]);
    expect(JSON.stringify(r)).not.toContain("Owner");
    expect(parseSubscriptionCsv("foo,bar\nx,y").problems[0]).toMatch(/no subscription id and subscription name columns/);
  });

  it("reports rows it cannot read, and keeps the last of a subscription named twice", () => {
    const r = parseSubscriptionCsv(`subscription_id,subscription_name\nnot-a-guid,X\n${A},\n${A},One\n${A},Two`);
    expect(r.subscriptions.map((t) => t.name)).toEqual(["Two"]);
    expect(r.problems).toEqual([
      'Line 2: "not-a-guid" is not a subscription id (a GUID).',
      `Line 3: subscription ${A} has no name.`,
      `Line 5: subscription ${A} is named twice; the last name is kept.`,
    ]);
  });

  it("keeps no email address, key or secret, and no formula", () => {
    const r = parseSubscriptionCsv(`${A},billing admin@contoso.com\n${B},=HYPERLINK("x")`);
    expect(r.subscriptions.map((t) => t.name)).toEqual(['HYPERLINK("x")']);
    expect(r.problems[0]).toMatch(/email address/);
    expect(JSON.stringify(r)).not.toContain("admin@");
    for (const bad of [`${A},x\nclient_secret,abc`, `${A},Endpoint=sb://x/;SharedAccessKey=abc`, `subscription_id,subscription_name,password\n${A},x,p`]) {
      const s = parseSubscriptionCsv(bad);
      expect(s.subscriptions).toEqual([]);
      expect(s.problems[0]).toMatch(/key, secret or password/);
    }
  });
});

describe("in the catalog", () => {
  const sub = (id: string, instance = "acme"): Entity => ({
    id: `${instance}:azureSubscription:${id}`, type: "azureSubscription", name: id, displayName: `Azure subscription ${id}`, instance, product: "splunk",
    properties: { addOns: ["Splunk Add-on for Microsoft Cloud Services"] },
  } as Entity);
  const input = { id: "acme:input:mscs_azure_audit://prod", type: "input", name: "mscs_azure_audit://prod", instance: "acme", product: "splunk" } as Entity;
  const bundle = (): CatalogBundle => withContentKey({
    schemaVersion: "0.2",
    generatedAt: "2026-12-14T00:00:00Z",
    instances: [{ id: "acme", name: "Acme", kind: "splunkEnterprise" }],
    entities: [input, sub(A), sub(A, "acme-stg"), sub(B)],
    edges: [{ from: input.id, to: `acme:azureSubscription:${A}`, type: "uses" }],
  } as never, "g1:abc");

  it("names the subscriptions it has, in every stack, found by name, and leaves the rest", () => {
    const names = saved(`${A},Contoso production\n${C},Not in the catalog`);
    const b = withSubscriptionNames(bundle(), names);
    expect(contentKey(b)).toBe(`g1:abc:sn${subscriptionSignature(names)}`);
    for (const id of [`acme:azureSubscription:${A}`, `acme-stg:azureSubscription:${A}`]) {
      const s = b.entities.find((e) => e.id === id)!;
      expect(s.displayName).toBe("Contoso production (Azure subscription)");
      expect(s.properties).toMatchObject({ subscriptionName: "Contoso production", subscriptionNameImportedBy: "admin" });
    }
    expect(b.entities.find((e) => e.id === `acme:azureSubscription:${B}`)!.displayName).toBe(`Azure subscription ${B}`);
    const c = new Catalog(b);
    expect(c.edgesFrom(input.id).map((x) => c.byId.get(x.to)?.displayName)).toEqual(["Contoso production (Azure subscription)"]);
    const s = new EntitySearch(b.entities, { type: FACETS.type });
    expect(s.query("contoso").results.map((e) => e.type)).toEqual(["azureSubscription", "azureSubscription"]);
  });

  it("replaces names added before, takes them away when removed, and goes with tenant names", () => {
    const once = withSubscriptionNames(bundle(), saved(`${A},Old`));
    const again = withSubscriptionNames(once, saved(`${A},New`));
    expect(again.entities.find((e) => e.id === `acme:azureSubscription:${A}`)!.displayName).toBe("New (Azure subscription)");
    const none = withSubscriptionNames(again, []);
    const s = none.entities.find((e) => e.id === `acme:azureSubscription:${A}`)!;
    expect(s.displayName).toBe(`Azure subscription ${A}`);
    expect(s.properties).toEqual({ addOns: ["Splunk Add-on for Microsoft Cloud Services"] });
    const plain = bundle();
    expect(withSubscriptionNames(plain, [])).toBe(plain);
    // Tenant names leave subscriptions alone.
    expect(withTenantNames(plain, [])).toBe(plain);
  });
});

describe("kept in the Splunk app", () => {
  it("saves id and name only, in the app's own collection, and removes only subscription names", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "admin" } }] }));
      return new Response("[]");
    };
    const store = subscriptionStore(fetchFn);
    await store.save(parseSubscriptionCsv(`${A},Contoso`).subscriptions);
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(post.url).toContain("/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/batch_save");
    const docs = JSON.parse(String(post.init!.body)) as Record<string, unknown>[];
    expect(Object.keys(docs[0]).sort()).toEqual(["_key", "at", "by", "kind", "name", "subscriptionId"]);
    await expect(store.remove("aztenant-x")).rejects.toThrow(/Not an imported subscription name/);
    await store.remove(`azsub-${A}`);
    expect(calls.at(-1)!.init?.method).toBe("DELETE");
    await store.removeAll();
    expect(decodeURIComponent(calls.at(-1)!.url)).toContain('query={"kind":"azureSubscriptionName"}');
  });
});
