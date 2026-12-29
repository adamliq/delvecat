import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { buildChanges, combineChanges } from "./changes";
import { removedMark, schemaChanges, sourcetypeFieldReaders } from "./schemaChanges";

const ent = (id: string, extra: Record<string, unknown> = {}) => {
  const [instance, type, ...rest] = id.split(":");
  return { id, type, name: rest.join(":"), instance, product: "splunk", ...extra };
};
const field = (st: string, f: string, props: Record<string, unknown> = { numeric: false, observed: { coverage: 1 } }, extra: Record<string, unknown> = {}) =>
  ent(`s:field:${st}/${f}`, { displayName: f, properties: { sourcetype: st, field: f, ...props }, ...extra });
const pii = { governance: { classifications: [{ name: "PII", derived: false, how: "annotated", sensitive: true }] } };
const uses = (...names: string[]) => ({ lineage: { fields: { source: "events", used: names.map((name) => ({ name, how: ["select"] })) } } });

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-03T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "Stack", kind: "splunkEnterprise" }],
  entities: [
    ent("s:sourcetype:web"), ent("s:sourcetype:win"), ent("s:sourcetype:audit"), ent("s:index:main"),
    field("web", "status"), field("web", "bytes", { numeric: true, observed: {} }),
    field("win", "EventCode"), field("win", "user", undefined, pii),
    field("web", "clientip", undefined, pii), field("web", "email", undefined, pii),
    ent("s:savedSearch:direct", uses("product_id", "status")),
    ent("s:savedSearch:viaIndex", uses("product_id", "action")),
    ent("s:savedSearch:otherSt", uses("product_id")),
    ent("s:savedSearch:audit", uses("action")),
    ent("s:savedSearch:lk", { lineage: { fields: { source: "lookup", used: [{ name: "weight", how: ["lookup"] }] } } }),
    ent("s:kvCollection:iocs", { properties: { fields: { indicator: "string", weight: "number" } } }),
    ent("s:dataModelDataset:Risk", { properties: { fields: ["a", "c"] } }),
  ],
  edges: [
    { from: "s:sourcetype:web", to: "s:index:main", type: "feeds" },
    { from: "s:sourcetype:audit", to: "s:index:main", type: "feeds" },
    { from: "s:savedSearch:direct", to: "s:sourcetype:web", type: "reads" },
    { from: "s:savedSearch:viaIndex", to: "s:index:main", type: "reads" },
    { from: "s:savedSearch:otherSt", to: "s:index:main", type: "reads" },
    { from: "s:savedSearch:otherSt", to: "s:sourcetype:win", type: "reads" },
    { from: "s:savedSearch:audit", to: "s:sourcetype:audit", type: "reads" },
    { from: "s:savedSearch:lk", to: "s:kvCollection:iocs", type: "reads" },
  ],
  changes: {
    previousGeneratedAt: "2026-11-02T00:00:00Z",
    added: ["s:field:win/user", "s:field:web/email"],
    modified: ["s:field:web/bytes", "s:kvCollection:iocs", "s:dataModelDataset:Risk"],
    removed: [
      { id: "s:field:web/product_id", type: "field", name: "web/product_id", sampled: true },
      { id: "s:field:web/action", type: "field", name: "web/action", sampled: false },
      { id: "s:field:audit/action", type: "field", name: "audit/action", sampled: true },
      { id: "s:field:web/old", type: "field", name: "web/old" },
    ],
    details: {
      "s:field:web/bytes": [{ key: "properties.numeric", before: false, after: true }],
      "s:kvCollection:iocs": [{ key: "properties.fields", before: "{\"indicator\": \"string\", \"threat\": \"string\", \"weight\": \"string\"}", after: "{\"indicator\": \"string\", \"weight\": \"number\"}" }],
      "s:dataModelDataset:Risk": [{ key: "properties.fields", before: "[\"a\",\"b\"]", after: "[\"a\",\"c\"]", added: ["c"], removed: ["b"] }],
    },
  },
} as unknown as CatalogBundle;

const cat = new Catalog(bundle);
const s = schemaChanges(cat, combineChanges(buildChanges(cat), 0, 1)!);
const removed = (holder: string, f: string) => s.removed.find((c) => c.holder.name === holder && c.field === f)!;

describe("schema drift", () => {
  it("finds the searches that still read a removed sourcetype field", () => {
    expect(sourcetypeFieldReaders(cat, "s", "web", "product_id").map((e) => e.name)).toEqual(["direct", "viaIndex"]);
  });
  it("marks a removed sampled field firm when its sourcetype was sampled again, and counts the breakage", () => {
    const c = removed("web", "product_id");
    expect(c).toMatchObject({ origin: "sample", firm: true });
    expect(removedMark(c)).toBe("breaks 2 searches");
  });
  it("marks a removed configuration field firm", () => {
    expect(removed("web", "action")).toMatchObject({ origin: "configuration", firm: true });
    expect(removedMark(removed("web", "action"))).toBe("breaks 1 search");
  });
  it("marks a sampled field of a sourcetype not sampled now as not seen in this sample", () => {
    const c = removed("audit", "action");
    expect(c.firm).toBe(false);
    expect(removedMark(c)).toBe("not seen in this sample");
    expect(c.readers?.map((e) => e.name)).toEqual(["audit", "viaIndex"]);
  });
  it("keeps a field of an older build (origin not known) firm when its sourcetype is sampled", () => {
    expect(removed("web", "old")).toMatchObject({ origin: "unknown", firm: true });
    expect(removedMark(removed("web", "old"))).toBe("");
  });
  it("lists breaking removals first", () => {
    expect(s.removed[0].readers?.length).toBeGreaterThan(0);
    expect(s.removed[0].firm).toBe(true);
  });
  it("finds type changes of fields and of a collection's fields", () => {
    expect(s.typed.map((c) => [c.holder.name, c.field, c.before, c.after])).toEqual([
      ["iocs", "weight", "string", "number"],
      ["web", "bytes", "text", "number"],
    ]);
  });
  it("reads field lists of collections and datasets", () => {
    expect(removed("iocs", "threat")).toMatchObject({ origin: "configuration", firm: true });
    expect(removed("Risk", "b")).toBeTruthy();
    expect(s.added.find((c) => c.holder.name === "Risk")?.field).toBe("c");
  });
  it("marks a sensitive field in an object with no other sensitive field as a spread", () => {
    const user = s.added.find((c) => c.field === "user")!;
    const email = s.added.find((c) => c.field === "email")!;
    expect(user).toMatchObject({ sensitive: true, spread: true });
    // web already had clientip classified.
    expect(email).toMatchObject({ sensitive: true, spread: false });
    expect(s.added[0].field).toBe("user");
  });
  it("sums up by object", () => {
    const web = s.holders.find((h) => h.holder.key === "s:sourcetype:web")!;
    expect(web).toMatchObject({ added: 1, removed: 3, typed: 1, breaks: 3 });
    expect(s.holders[0].holder.key).toBe("s:sourcetype:web");
    expect(s.capped).toBe(false);
  });
  it("counts modified holders without details", () => {
    const r = combineChanges(buildChanges(cat), 0, 1)!;
    const t = schemaChanges(cat, { ...r, details: {} });
    expect(t.noDetails).toBe(3);
    expect(t.typed).toEqual([]);
  });
});

describe("schema drift, review fixes", () => {
  const b2 = {
    ...bundle,
    entities: [
      ent("s:sourcetype:app"), ent("s:sourcetype:quiet"),
      field("app", "username", undefined, pii), field("app", "level"),
      ent("s:dashboard:ops", uses("level")),
      ent("s:savedSearch:q", uses("level")),
    ],
    edges: [
      { from: "s:dashboard:ops", to: "s:sourcetype:app", type: "reads" },
      { from: "s:savedSearch:q", to: "s:sourcetype:app", type: "reads" },
    ],
    changes: {
      previousGeneratedAt: "2026-11-02T00:00:00Z",
      added: ["s:field:app/username"], modified: [], details: {},
      removed: [
        { id: "s:field:app/user", type: "field", name: "app/user", sampled: true, sensitive: true },
        { id: "s:field:app/level", type: "field", name: "app/level", sampled: false },
        { id: "s:field:quiet/x", type: "field", name: "quiet/x" },
        { id: "s:field:gone/y", type: "field", name: "gone/y", sampled: true },
        { id: "s:sourcetype:gone", type: "sourcetype", name: "gone" },
      ],
    },
  } as unknown as CatalogBundle;
  const c2 = new Catalog(b2);
  const r2 = combineChanges(buildChanges(c2), 0, 1)!;
  const t = schemaChanges(c2, r2);
  const rm = (h: string, f: string) => t.removed.find((c) => c.holder.name === h && c.field === f)!;

  it("does not call a sensitive field renamed in the same object a spread", () => {
    expect(t.added.find((c) => c.field === "username")).toMatchObject({ sensitive: true, spread: false });
  });
  it("is sure a sampled field is gone when its sourcetype went too", () => {
    expect(rm("gone", "y")).toMatchObject({ origin: "sample", firm: true });
  });
  it("says where an older build's field came from is not known, on a sourcetype not sampled", () => {
    const c = rm("quiet", "x");
    expect(c.firm).toBe(false);
    expect(removedMark(c)).toBe("origin not known");
  });
  it("says readers, not searches, when a dashboard reads the field", () => {
    expect(removedMark(rm("app", "level"))).toBe("breaks 2 readers");
  });
  it("says when the range does not end at the latest build", () => {
    expect(t.notLatest).toBe(false);
    expect(schemaChanges(c2, r2, false).notLatest).toBe(true);
  });
  it("counts by object before the lists are cut", () => {
    const many = Array.from({ length: 510 }, (_, i) => ({ id: `s:field:app/f${i}`, type: "field", name: `app/f${i}`, sampled: false }));
    const u = schemaChanges(c2, { ...r2, removed: many });
    expect(u.capped).toBe(true);
    expect(u.removed).toHaveLength(500);
    expect(u.holders.find((h) => h.holder.name === "app")?.removed).toBe(510);
  });
});
