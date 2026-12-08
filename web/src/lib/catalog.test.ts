import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { BundleError, bundleOverride, Catalog, compactEdges, contentKey, defaultBundleUrl, fingerprint, openLocalFiles, parseBundle } from "./catalog";
import { pluralTypeLabel, typeLabel } from "./labels";
import { EntitySearch } from "./search";

const bundle: CatalogBundle = {
  schemaVersion: "0.1.0",
  generatedAt: "2026-11-01T00:00:00Z",
  generator: { name: "test", version: "0" },
  instances: [{ id: "acme", name: "acme", kind: "splunkEnterprise" }],
  entities: [
    { id: "acme:app:acme_web", type: "app", name: "acme_web", product: "splunk", instance: "acme" },
    { id: "acme:index:web", type: "index", name: "web", product: "splunk", instance: "acme", app: "acme_web" },
    {
      id: "acme:savedSearch:acme_web/nobody/Web - Top Error Pages",
      type: "savedSearch",
      name: "Web - Top Error Pages",
      product: "splunk",
      instance: "acme",
      app: "acme_web",
      properties: { search: "index=summary_web | stats sum(count) by uri_path" },
    },
    {
      id: "acme:macro:acme_secops/nobody/rare_port_threshold(1)",
      type: "macro",
      name: "rare_port_threshold(1)",
      product: "splunk",
      instance: "acme",
      app: "acme_secops",
      description: "Threshold for rare destination ports",
    },
  ],
  edges: [{ from: "acme:app:acme_web", to: "acme:index:web", type: "contains" }],
};

describe("parseBundle", () => {
  it("accepts a valid bundle", () => {
    expect(parseBundle(JSON.stringify(bundle)).entities).toHaveLength(4);
  });
  it.each([
    ["not json", "{"],
    ["missing version", "{}"],
    ["future version", JSON.stringify({ ...bundle, schemaVersion: "2.0.0" })],
    ["missing arrays", JSON.stringify({ schemaVersion: "0.1.0" })],
  ])("rejects %s", (_, text) => {
    expect(() => parseBundle(text)).toThrow(BundleError);
  });
});

describe("Catalog", () => {
  const c = new Catalog(bundle);
  it("indexes edges both ways", () => {
    expect(c.edgesFrom("acme:app:acme_web")).toHaveLength(1);
    expect(c.edgesTo("acme:index:web")[0].from).toBe("acme:app:acme_web");
    expect(c.edgesTo("nope")).toEqual([]);
    expect(c.edgeCount("acme:index:web")).toBe(c.edgesFrom("acme:index:web").length + c.edgesTo("acme:index:web").length);
    expect(c.edgeCount("nope")).toBe(0);
  });
  it("counts by type", () => {
    expect(c.countBy("type").get("index")).toBe(1);
  });
});

describe("EntitySearch", () => {
  const s = new EntitySearch(bundle.entities);
  it("finds by name tokens", () => {
    expect(s.search("error pages").map((e) => e.name)).toEqual(["Web - Top Error Pages"]);
  });
  it("finds by SPL body split on Splunk separators", () => {
    expect(s.search("summary_web").map((e) => e.type)).toContain("savedSearch");
    expect(s.search("uri_path")[0].type).toBe("savedSearch");
  });
  it("finds by prefix and description", () => {
    expect(s.search("thresh")[0].type).toBe("macro");
    expect(s.search("destination")[0].type).toBe("macro");
  });
  it("applies filters, and lists everything for an empty query", () => {
    expect(s.search("", { app: "acme_web" })).toHaveLength(2);
    expect(s.search("", { type: "index" }).map((e) => e.name)).toEqual(["web"]);
    expect(s.search("")).toHaveLength(4);
  });
});

describe("helpers", () => {
  it("labels types", () => {
    expect(typeLabel("savedSearch")).toBe("Saved Search");
    expect(typeLabel("soarPlaybook")).toBe("SOAR Playbook");
    expect(pluralTypeLabel("index")).toBe("Indexes");
    expect(pluralTypeLabel("correlationSearch")).toBe("Detections");
    expect(pluralTypeLabel("macro")).toBe("Macros");
    expect(pluralTypeLabel("savedSearch")).toBe("Saved Searches");
    expect(pluralTypeLabel("dashboard")).toBe("Dashboards");
  });
  it("lets a same-site ?bundle= override the bundle url, and nothing else (R-19)", () => {
    const at = (search: string) => ({ search, href: `https://app.example/delvecat/${search}`, origin: "https://app.example" });
    expect(defaultBundleUrl(at("?bundle=other.json"))).toBe("other.json");
    expect(defaultBundleUrl(at("?bundle=/x/y.json"))).toBe("/x/y.json");
    expect(defaultBundleUrl(at("?bundle=https://app.example/z.json"))).toBe("https://app.example/z.json");
    for (const bad of ["https://evil.example/y.json", "//evil.example/y.json", "data:application/json,{}", "javascript:alert(1)"]) {
      expect(defaultBundleUrl(at(`?bundle=${encodeURIComponent(bad)}`))).toMatch(/catalog\/catalog\.json$/);
      expect(bundleOverride(at(`?bundle=${encodeURIComponent(bad)}`)).refused).toBe(bad);
    }
    expect(defaultBundleUrl(at(""))).toMatch(/catalog\.json$/);
  });
});

describe("compact relationships (schema 0.2)", () => {
  it("expands an edge table, and compacting round-trips", () => {
    const edges = [
      { from: "i:app:a", to: "i:index:web", type: "contains" as const, origin: "config" as const },
      { from: "i:app:a", to: "i:index:web", type: "reads" as const },
    ];
    const table = compactEdges(edges);
    expect(table.rows).toEqual([0, 1, 0, 0, 0, 1, 1, -1]);
    const stored = { schemaVersion: "0.2.0", modelVersion: "0.1.2", generatedAt: "2026-11-27T00:00:00Z", instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }], entities: [], edges: [], edgeTable: table };
    const b = parseBundle(JSON.stringify(stored));
    expect(b.edges).toEqual(edges);
    expect(b.schemaVersion).toBe("0.1.2");
    expect((b as unknown as { edgeTable?: unknown }).edgeTable).toBeUndefined();
  });
  it("refuses a version it does not know", () => {
    expect(() => parseBundle(JSON.stringify({ schemaVersion: "0.3.0", instances: [], entities: [], edges: [] }))).toThrow(/Unsupported schema version/);
  });
});

describe("what a loaded catalog is", () => {
  it("is told by its files' content, also when its build time and size stay the same", async () => {
    const file = (b: unknown) => new File([JSON.stringify(b)], "catalog.json");
    const annotated = { ...bundle, entities: bundle.entities.map((e, i) => (i ? e : { ...e, annotations: { description: "Web shop" } })) };
    const a = await openLocalFiles([file(bundle)]);
    const again = await openLocalFiles([file(bundle)]);
    const b = await openLocalFiles([file(annotated)]);
    expect(contentKey(a.bundle)).toMatch(/\S/);
    expect(contentKey(again.bundle)).toBe(contentKey(a.bundle));
    expect(contentKey(b.bundle)).not.toBe(contentKey(a.bundle));
    expect(contentKey(parseBundle(JSON.stringify(bundle)))).toBeUndefined(); // only loads know it
  });

  it("fingerprints bytes, every byte counting", () => {
    const bytes = new TextEncoder().encode(JSON.stringify(bundle));
    const changed = bytes.slice();
    changed[changed.length - 3] ^= 1;
    expect(fingerprint(bytes)).toBe(fingerprint(bytes.slice()));
    expect(fingerprint(changed)).not.toBe(fingerprint(bytes));
    expect(fingerprint(bytes.subarray(1))).not.toBe(fingerprint(bytes.subarray(0, bytes.length - 1)));
    const words = new Uint8Array(4096).fill(7);
    const moved = words.slice();
    moved[1000] = 8;
    expect(fingerprint(moved)).not.toBe(fingerprint(words));
  });
});

describe("catalogs off their schema", () => {
  it("still load: objects get a name and object properties; objects without an id are left out", async () => {
    const { parseBundle } = await import("./catalog");
    const raw = JSON.stringify({
      schemaVersion: "0.2.0", generatedAt: "2026-12-01T00:00:00Z", generator: { name: "t", version: "0" },
      instances: [{ id: "x", name: "x", kind: "splunkEnterprise" }],
      entities: [
        { id: "x:savedSearch:app/noname", type: "savedSearch", instance: "x" },
        { id: "x:index:web", type: "index", name: "web", instance: "x", properties: "oops" },
        { type: "index", name: "no id", instance: "x" },
      ],
      edges: [],
    });
    const b = parseBundle(raw);
    expect(b.entities.map((e) => [e.id, e.name, e.properties])).toEqual([["x:savedSearch:app/noname", "app/noname", undefined], ["x:index:web", "web", undefined]]);
  });
});
