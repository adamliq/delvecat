import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import {
  domainFollowId, exportFollowList, feedEmpty, follow, followedIds, followFeed, followTarget, importFollowList, isFollowed,
  markSeen, parseFollowList, productFollowId, resetFollowForTests, seenOf, toggleFollow, unfollow,
} from "./follow";
import type { Risk } from "./risk";

const ent = (id: string, extra: Record<string, unknown> = {}) => {
  const [instance, type, ...rest] = id.split(":");
  return { id, type, name: rest.join(":"), instance, product: "splunk", ...extra };
};
const finding = (check: string, since: string) => ({ health: { status: "warning", checks: [{ check, status: "warning", message: check, since }] } });

const bundle = {
  schemaVersion: "0.2.0", generatedAt: "2026-11-04T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "s", name: "Stack", kind: "splunkEnterprise" }],
  entities: [
    ent("s:index:web", { annotations: { domain: "Web" }, ...finding("noData", "2026-11-04T00:00:00Z") }),
    ent("s:sourcetype:access", { annotations: { domain: "Web" }, ...finding("oldFinding", "2026-10-01T00:00:00Z") }),
    ent("s:savedSearch:report", { annotations: { domain: "Web" } }),
    ent("s:savedSearch:alert"),
    ent("s:macro:m"),
  ],
  edges: [],
  domains: [{ name: "Web" }],
  dataProducts: [{ name: "Web analytics", assets: ["s:index:web", "s:savedSearch:report"] }],
  changes: {
    previousGeneratedAt: "2026-11-03T00:00:00Z",
    added: ["s:index:web"], modified: ["s:savedSearch:alert"], removed: [{ id: "s:lookup:gone", type: "lookup", name: "gone" }],
    details: { "s:savedSearch:alert": [{ key: "properties.search", before: "a", after: "b" }] },
    relationships: { counts: { reads: { added: 1 } }, added: [{ from: "s:savedSearch:alert", type: "reads", to: "s:index:web" }], removed: [] },
  },
  changeHistory: [
    { generatedAt: "2026-11-03T00:00:00Z", previousGeneratedAt: "2026-11-02T00:00:00Z", added: [], removed: [], modified: ["s:sourcetype:access"],
      details: { "s:sourcetype:access": [{ key: "properties.TRUNCATE", before: "10000", after: "0" }] } },
  ],
} as unknown as CatalogBundle;

const cat = new Catalog(bundle);

function memoryStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), clear: () => m.clear(), key: () => null, length: 0 };
}

beforeEach(() => { vi.stubGlobal("localStorage", memoryStorage()); resetFollowForTests(); });
afterEach(() => { vi.unstubAllGlobals(); resetFollowForTests(); });

describe("follow list", () => {
  it("follows and unfollows ids, kept in localStorage under delvecat.follow", () => {
    follow("s:macro:m", cat);
    expect(isFollowed("s:macro:m")).toBe(true);
    expect(JSON.parse(localStorage.getItem("delvecat.follow")!)).toEqual(["s:macro:m"]);
    // The first look starts at the build before this one.
    expect(seenOf("s:macro:m")?.at).toBe("2026-11-03T00:00:00Z");
    toggleFollow("s:macro:m", cat);
    expect(followedIds()).toEqual([]);
    expect(seenOf("s:macro:m")).toBeUndefined();
  });
  it("exports and imports a follow list as JSON", () => {
    follow("s:macro:m", cat);
    const text = exportFollowList();
    expect(JSON.parse(text)).toEqual({ kind: "delvecat.follow", version: 1, ids: ["s:macro:m"] });
    unfollow("s:macro:m");
    expect(importFollowList(JSON.stringify({ ids: ["s:macro:m", domainFollowId("Web"), 3] }), cat)).toBe(2);
    expect(followedIds()).toEqual(["s:macro:m", "@domain:Web"]);
    expect(importFollowList(text, cat)).toBe(0);
    expect(parseFollowList('["a","a","b"]')).toEqual(["a", "b"]);
    expect(() => parseFollowList("{}")).toThrow(/no follow list/);
    expect(() => parseFollowList("nope")).toThrow(/not JSON/);
  });
});

describe("follow targets", () => {
  it("covers a domain's and a data product's indexes and sourcetypes", () => {
    expect(followTarget(cat, domainFollowId("Web")).members.map((e) => e.id).sort()).toEqual(["s:index:web", "s:sourcetype:access"]);
    expect(followTarget(cat, productFollowId("Web analytics")).members.map((e) => e.id)).toEqual(["s:index:web"]);
    expect(followTarget(cat, productFollowId("Nope")).missing).toBe(true);
    expect(followTarget(cat, "s:lookup:gone")).toMatchObject({ missing: true, label: "gone" });
  });
});

describe("since you looked", () => {
  it("shows the latest build's changes, relationships and new findings for a new follow", () => {
    follow("s:savedSearch:alert", cat);
    const f = followFeed(cat, "s:savedSearch:alert");
    expect(f.steps).toBe(1);
    expect(f.modified.map((m) => m.rows[0].after)).toEqual(["b"]);
    expect(f.linksGained).toHaveLength(1);
    follow(domainFollowId("Web"), cat);
    const d = followFeed(cat, domainFollowId("Web"));
    expect(d.added.map((e) => e.id)).toEqual(["s:index:web"]);
    // TRUNCATE changed two builds ago: before the last look.
    expect(d.modified).toEqual([]);
    expect(d.newFindings.map((x) => x.check)).toEqual(["noData"]);
  });
  it("counts every build since an older look, and says when it is older than those kept", () => {
    follow(domainFollowId("Web"), cat);
    localStorage.setItem("delvecat.follow.seen", JSON.stringify({ "@domain:Web": { at: "2026-11-02T12:00:00Z" } }));
    resetFollowForTests();
    localStorage.setItem("delvecat.follow", JSON.stringify(["@domain:Web"]));
    const f = followFeed(cat, domainFollowId("Web"));
    expect(f.steps).toBe(2);
    expect(f.capped).toBe(false);
    expect(f.modified.map((m) => m.entity.id)).toEqual(["s:sourcetype:access"]);
    localStorage.setItem("delvecat.follow.seen", JSON.stringify({ "@domain:Web": { at: "2026-01-01T00:00:00Z" } }));
    expect(followFeed(cat, domainFollowId("Web")).capped).toBe(true);
  });
  it("lists a removed followed object, findings gone since the snapshot, and at-risk members", () => {
    follow("s:lookup:gone", cat);
    expect(followFeed(cat, "s:lookup:gone").removed.map((r) => r.id)).toEqual(["s:lookup:gone"]);
    follow(domainFollowId("Web"), cat);
    markSeen(cat, [domainFollowId("Web")]);
    expect(seenOf(domainFollowId("Web"))?.findings?.sort()).toEqual(["s:index:web|noData", "s:sourcetype:access|oldFinding"]);
    const seen = JSON.parse(localStorage.getItem("delvecat.follow.seen")!);
    seen["@domain:Web"].findings.push("s:index:web|fixedOne");
    localStorage.setItem("delvecat.follow.seen", JSON.stringify(seen));
    const risk = new Map<string, Risk>([["s:sourcetype:access", { severity: "warning", causes: [] }]]);
    const f = followFeed(cat, domainFollowId("Web"), risk);
    expect(f.steps).toBe(0);
    expect(f.newFindings).toEqual([]);
    expect(f.goneFindings).toEqual([{ id: "s:index:web", check: "fixedOne", entity: cat.byId.get("s:index:web") }]);
    expect(f.atRisk.map((x) => x.entity.id)).toEqual(["s:sourcetype:access"]);
    expect(feedEmpty(f)).toBe(false);
    expect(feedEmpty(followFeed(cat, domainFollowId("Web")))).toBe(false);
  });
});

describe("review fixes", () => {
  const b2 = {
    ...bundle,
    changes: {
      previousGeneratedAt: "2026-11-03T00:00:00Z", added: [], modified: [],
      removed: [
        { id: "s:index:old", type: "index", name: "old", domain: "Web", dataProducts: ["Web analytics"] },
        { id: "s:sourcetype:other", type: "sourcetype", name: "other", domain: "Ops" },
      ],
      details: {},
      relationships: { counts: { reads: { removed: 1 } }, added: [], removed: [{ from: "s:savedSearch:alert", type: "reads", to: "s:index:old" }] },
    },
    resolvedFindings: [
      { id: "s:index:old", type: "index", name: "old", check: "noData", status: "warning", message: "x", how: "removed" },
      { id: "s:macro:m", type: "macro", name: "m", check: "unused", status: "warning", message: "x", how: "fixed" },
    ],
    changeHistory: [],
  } as unknown as CatalogBundle;
  const c2 = new Catalog(b2);

  it("shows an index removed from a followed domain or data product, and its lost relationships", () => {
    follow(domainFollowId("Web"), c2);
    const d = followFeed(c2, domainFollowId("Web"));
    expect(d.removed.map((r) => r.id)).toEqual(["s:index:old"]);
    expect(d.linksLost.map((l) => l.to)).toEqual(["s:index:old"]);
    follow(productFollowId("Web analytics"), c2);
    expect(followFeed(c2, productFollowId("Web analytics")).removed.map((r) => r.id)).toEqual(["s:index:old"]);
  });
  it("lists what the latest build fixed on the first look after following", () => {
    follow(domainFollowId("Web"), c2);
    expect(followFeed(c2, domainFollowId("Web")).goneFindings.map((g) => `${g.id}|${g.check}`)).toEqual(["s:index:old|noData"]);
    follow("s:macro:m", c2);
    expect(followFeed(c2, "s:macro:m").goneFindings.map((g) => g.check)).toEqual(["unused"]);
    expect(seenOf("s:macro:m")?.looked).toBeUndefined();
    markSeen(c2, ["s:macro:m"]);
    expect(seenOf("s:macro:m")?.looked).toMatch(/^\d{4}-/);
  });
  it("keeps what was marked seen when the browser's storage is full", () => {
    follow("s:macro:m", cat);
    localStorage.setItem("delvecat.follow.seen", JSON.stringify({ "s:macro:m": { at: "2026-01-01T00:00:00Z" } }));
    const full = localStorage.setItem;
    localStorage.setItem = () => { throw new Error("QuotaExceededError"); };
    markSeen(cat, ["s:macro:m"]);
    localStorage.setItem = full;
    expect(seenOf("s:macro:m")?.at).toBe("2026-11-04T00:00:00Z");
  });
});
