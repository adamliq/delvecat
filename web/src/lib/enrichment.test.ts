import { describe, expect, it } from "vitest";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { Catalog } from "./catalog";
import {
  browserEnrichmentStore,
  compile,
  enrichmentKey,
  howLabel,
  resolveAll,
  resolveEntity,
  resolveOwn,
  splunkEnrichmentStore,
  validate,
  type Enrichment,
} from "./enrichment";

const ent = (id: string): Entity => {
  const [instance, type, ...rest] = id.split(":");
  const name = rest.join(":");
  return { id, instance, type, name, product: "splunk", properties: {} } as unknown as Entity;
};

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "a", name: "a", kind: "splunkEnterprise" }, { id: "b", name: "b", kind: "splunkEnterprise" }],
  entities: [
    ent("a:host:web01"), ent("a:host:web02"), ent("a:host:db01"), ent("b:host:web01"),
    ent("a:sourcetype:pan:traffic"), ent("a:sourcetype:syslog"),
    ent("a:input:udp://514"), ent("a:input:monitor:///var/log/messages"),
    ent("a:source:/var/log/messages"),
    ent("a:index:main"),
  ],
  edges: [
    { from: "a:input:udp://514", to: "a:sourcetype:pan:traffic", type: "feeds" },
    { from: "a:input:udp://514", to: "a:index:main", type: "feeds" },
    { from: "a:input:monitor:///var/log/messages", to: "a:sourcetype:syslog", type: "feeds" },
  ],
} as unknown as CatalogBundle;

const e = (x: Partial<Enrichment> & Pick<Enrichment, "type" | "pattern">, at = "2026-12-01T00:00:00Z"): Enrichment => ({
  _key: enrichmentKey(x.type, x.instance, x.pattern),
  at,
  ...x,
});

describe("checking an entry", () => {
  it("needs a kind, a name and at least one value", () => {
    expect(validate({ type: "host", pattern: "web01", vendor: "Dell" })).toEqual([]);
    expect(validate({ type: "index" as never, pattern: "x", vendor: "v" }).join()).toMatch(/kind of object/);
    expect(validate({ type: "host", pattern: " ", vendor: "v" }).join()).toMatch(/Enter the object's name/);
    expect(validate({ type: "host", pattern: "web01" }).join()).toMatch(/at least one/);
    expect(validate({ type: "host", pattern: "**", owner: "x" }).join()).toMatch(/match everything/);
  });

  it("refuses email addresses in any value or the note", () => {
    expect(validate({ type: "host", pattern: "web01", owner: "jo@example.com" }).join()).toMatch(/Owner looks like an email address/);
    expect(validate({ type: "host", pattern: "web01", systemId: "SYS-1", note: "ask a.b@corp.example.org" }).join()).toMatch(/note contains an email/);
    expect(validate({ type: "host", pattern: "web01", owner: "Web Platform @ EMEA" })).toEqual([]);
  });

  it("limits lengths", () => {
    expect(validate({ type: "host", pattern: "x", vendor: "v".repeat(121) }).join()).toMatch(/longer than 120/);
  });

  it("gives the same key to the same object or pattern, whatever its case", () => {
    expect(enrichmentKey("host", "", "WEB-*")).toBe(enrichmentKey("host", undefined, "web-*"));
    expect(enrichmentKey("host", "a", "web-*")).not.toBe(enrichmentKey("host", "", "web-*"));
    expect(enrichmentKey("source", "", "web-*")).not.toBe(enrichmentKey("host", "", "web-*"));
  });
});

describe("which entry gives an object its values", () => {
  it("an exact name beats a rule, a stack beats every stack, a longer pattern beats a shorter one", () => {
    const rules = compile([
      e({ type: "host", pattern: "*0?", owner: "Infra", vendor: "Generic" }),
      e({ type: "host", pattern: "web*", owner: "Web team", systemId: "SYS-WEB" }),
      e({ type: "host", pattern: "web*", instance: "a", systemId: "SYS-WEB-A" }),
      e({ type: "host", pattern: "WEB01", vendor: "Dell" }),
    ]);
    const a = resolveOwn({ type: "host", name: "web01", instance: "a" }, rules);
    expect(a.vendor).toMatchObject({ value: "Dell", how: "set" });
    expect(a.systemId).toMatchObject({ value: "SYS-WEB-A", how: "rule" });
    expect(a.owner).toMatchObject({ value: "Web team", how: "rule" });
    const b = resolveOwn({ type: "host", name: "web01", instance: "b" }, rules);
    expect(b.systemId?.value).toBe("SYS-WEB");
    expect(b.vendor?.value).toBe("Dell"); // an exact name with no stack applies everywhere
    const db = resolveOwn({ type: "host", name: "db01", instance: "a" }, rules);
    expect(db).toMatchObject({ owner: { value: "Infra" }, vendor: { value: "Generic" } });
    expect(db.systemId).toBeUndefined();
  });

  it("an entry for one stack only applies there", () => {
    const rules = compile([e({ type: "host", pattern: "web01", instance: "b", owner: "B team" })]);
    expect(resolveOwn({ type: "host", name: "web01", instance: "a" }, rules).owner).toBeUndefined();
    expect(resolveOwn({ type: "host", name: "web01", instance: "b" }, rules).owner?.value).toBe("B team");
  });

  it("the newer of two entries for the same thing wins", () => {
    const rules = compile([
      e({ type: "host", pattern: "web*", instance: "a", owner: "Old" }, "2026-01-01T00:00:00Z"),
      { ...e({ type: "host", pattern: "web?*", instance: "a", owner: "New" }, "2026-06-01T00:00:00Z") },
    ]);
    // "web?*" has the same literal length as "web*": the newer one wins.
    expect(resolveOwn({ type: "host", name: "web01", instance: "a" }, rules).owner?.value).toBe("New");
  });

  it("does not treat pattern characters in a name as a regular expression", () => {
    const rules = compile([e({ type: "source", pattern: "/var/log/(x)*.log", vendor: "V" })]);
    expect(resolveOwn({ type: "source", name: "/var/log/(x)-1.log", instance: "a" }, rules).vendor?.value).toBe("V");
    expect(resolveOwn({ type: "source", name: "/var/log/x-1.log", instance: "a" }, rules).vendor).toBeUndefined();
  });

  it("an input takes vendor and product from the sourcetype it feeds, not system or owner", () => {
    const catalog = new Catalog(bundle);
    const rules = compile([
      e({ type: "sourcetype", pattern: "pan:*", vendor: "Palo Alto Networks", product: "Firewall", owner: "Network" }),
      e({ type: "input", pattern: "udp://514", product: "Syslog relay" }),
    ]);
    const input = resolveEntity(catalog, catalog.byId.get("a:input:udp://514")!, rules);
    expect(input.vendor).toMatchObject({ value: "Palo Alto Networks", how: "inherited", via: "a:sourcetype:pan:traffic" });
    expect(input.product).toMatchObject({ value: "Syslog relay", how: "set" });
    expect(input.owner).toBeUndefined();
    expect(howLabel(input.vendor!, (id) => catalog.byId.get(id)!.name)).toBe("from sourcetype pan:traffic");
    expect(howLabel(input.product!)).toBe("set here");
  });

  it("resolves every input, sourcetype, source and host, and nothing else", () => {
    const rows = resolveAll(new Catalog(bundle), [e({ type: "host", pattern: "web*", systemId: "S" })]);
    expect(rows.map((r) => r.entity.type).sort()).toEqual(["host", "host", "host", "host", "input", "input", "source", "sourcetype", "sourcetype"]);
    expect(rows.filter((r) => r.values.systemId).map((r) => r.entity.id).sort()).toEqual(["a:host:web01", "a:host:web02", "b:host:web01"]);
    expect(howLabel(rows.find((r) => r.values.systemId)!.values.systemId!)).toBe("rule web*");
  });
});

describe("where entries are kept", () => {
  it("keeps them in this browser outside Splunk, trimmed, one per object or pattern", async () => {
    const a = await browserEnrichmentStore.save({ type: "host", pattern: " web* ", owner: " Web team ", vendor: "" });
    expect(a).toMatchObject({ pattern: "web*", owner: "Web team" });
    expect(a).not.toHaveProperty("vendor");
    await browserEnrichmentStore.save({ type: "host", pattern: "WEB*", owner: "Platform" });
    const list = await browserEnrichmentStore.list();
    expect(list.filter((x) => x._key === a._key)).toHaveLength(1);
    expect(list.find((x) => x._key === a._key)!.owner).toBe("Platform");
    await browserEnrichmentStore.remove(a._key);
    expect(await browserEnrichmentStore.list()).toEqual([]);
  });

  it("refuses an invalid entry before writing it", async () => {
    await expect(browserEnrichmentStore.save({ type: "host", pattern: "x", owner: "a@b.co" })).rejects.toThrow(/email/);
    expect(await browserEnrichmentStore.list()).toEqual([]);
  });

  it("writes to the app's KV collection with the form key in Splunk, and reads back only known fields", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fetchFn = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes("current-context")) return new Response(JSON.stringify({ entry: [{ content: { username: "alice" } }] }));
      if (!init?.method) {
        return new Response(JSON.stringify([
          { _key: "en-1", type: "host", pattern: "web*", owner: "Web", secret: "x", at: "t" },
          { _key: "en-2", type: "index", pattern: "main", owner: "x" },
        ]));
      }
      return new Response("[]");
    };
    const store = splunkEnrichmentStore(fetchFn);
    const saved = await store.save({ type: "sourcetype", pattern: "pan:*", vendor: "Palo Alto Networks" });
    expect(saved.by).toBe("alice");
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(post.url).toContain("/storage/collections/data/delvecat_enrichment/batch_save");
    expect(JSON.parse(String(post.init!.body))[0]).toMatchObject({ _key: saved._key, type: "sourcetype", vendor: "Palo Alto Networks" });
    const list = await store.list();
    expect(list).toEqual([{ _key: "en-1", type: "host", pattern: "web*", owner: "Web", at: "t" }]);
    await store.remove(saved._key);
    expect(calls.at(-1)!.init!.method).toBe("DELETE");
    expect(calls.at(-1)!.url).toContain(`/delvecat_enrichment/${saved._key}`);
  });

  it("explains who may enter values when Splunk refuses, and reads nothing when not allowed", async () => {
    const store = splunkEnrichmentStore(async (url) => (url.includes("current-context") ? new Response("{}") : new Response("", { status: 403 })));
    await expect(store.save({ type: "host", pattern: "x", owner: "y" })).rejects.toThrow(/delvecat_publisher/);
    expect(await store.list()).toEqual([]);
  });
});
