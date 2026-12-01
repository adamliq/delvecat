import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { Catalog } from "./catalog";
import { buildChanges, buildPoints, capabilityChanges, changesByType, combineChanges, listChange, objectHistory, type BuildChanges } from "./changes";

const bundle = {
  schemaVersion: "0.1.2", generatedAt: "2026-11-03T00:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }], entities: [], edges: [],
  changes: { previousGeneratedAt: "2026-11-02T00:00:00Z", added: [], removed: [], modified: ["x"],
    details: { x: [{ key: "properties.search", before: "a", after: "b" }] } },
  changeHistory: [
    { generatedAt: "2026-11-02T00:00:00Z", previousGeneratedAt: "2026-11-01T00:00:00Z", added: [], removed: [], modified: ["y"] },
    { generatedAt: "2026-11-01T00:00:00Z", previousGeneratedAt: "2026-10-31T00:00:00Z", added: ["x"], removed: [], modified: [] },
  ],
} as unknown as CatalogBundle;

describe("change history", () => {
  const c = new Catalog(bundle);
  it("lists this build's changes then the earlier ones, newest first", () => {
    expect(buildChanges(c).map((b) => b.generatedAt)).toEqual(["2026-11-03T00:00:00Z", "2026-11-02T00:00:00Z", "2026-11-01T00:00:00Z"]);
  });
  it("gives an object's history with what changed", () => {
    expect(objectHistory(c, "x")).toEqual([
      { generatedAt: "2026-11-03T00:00:00Z", kind: "modified", rows: [{ key: "properties.search", before: "a", after: "b" }] },
      { generatedAt: "2026-11-01T00:00:00Z", kind: "added", rows: [] },
    ]);
    expect(objectHistory(c, "z")).toEqual([]);
  });
});

describe("changes between two builds", () => {
  // Oldest to newest: b3 (1 Nov), b2 (2 Nov), b1 (3 Nov), b0 (4 Nov).
  const step = (at: string, prev: string, c: Partial<BuildChanges>): BuildChanges =>
    ({ generatedAt: at, previousGeneratedAt: prev, added: [], modified: [], removed: [], details: {}, ...c });
  const rm = (id: string) => ({ id, type: id.split(":")[1], name: id.split(":")[2] });
  const builds: BuildChanges[] = [
    step("4", "3", { modified: ["s:savedSearch:a"], details: { "s:savedSearch:a": [{ key: "search", before: "v2", after: "v3" }] }, removed: [rm("s:lookup:tmp")] }),
    step("3", "2", { added: ["s:lookup:tmp", "s:index:new"], modified: ["s:savedSearch:b"], details: { "s:savedSearch:b": [{ key: "cron", before: "x", after: "y" }] } }),
    step("2", "1", { modified: ["s:savedSearch:a", "s:savedSearch:b", "s:macro:m"], details: {
      "s:savedSearch:a": [{ key: "search", before: "v1", after: "v2" }], "s:savedSearch:b": [{ key: "cron", before: "y", after: "x" }] } }),
    step("1", "0", { removed: [rm("s:dashboard:d")] }),
  ];

  it("lists the points: each build and the one before the oldest", () => {
    expect(buildPoints(builds)).toEqual(["4", "3", "2", "1", "0"]);
  });

  it("one step is that build's own changes", () => {
    const c = combineChanges(builds, 0, 1)!;
    expect([c.added, c.modified, c.removed.map((r) => r.id)]).toEqual([[], ["s:savedSearch:a"], ["s:lookup:tmp"]]);
  });

  it("over several builds: net added, removed and modified, first before and last after", () => {
    const c = combineChanges(builds, 0, 4)!;
    expect(c.steps).toBe(4);
    expect(c.added).toEqual(["s:index:new"]); // the lookup was added and removed again: nothing
    expect(c.removed.map((r) => r.id)).toEqual(["s:dashboard:d"]);
    expect(c.modified.sort()).toEqual(["s:macro:m", "s:savedSearch:a"]); // b's cron went back to x
    expect(c.details["s:savedSearch:a"]).toEqual([{ key: "search", before: "v1", after: "v3" }]);
    expect(c.partial.has("s:macro:m")).toBe(true); // modified, no details kept
    expect(combineChanges(builds, 2, 2)).toBeUndefined();
  });

  it("removed and added again is modified", () => {
    const bs = [step("2", "1", { added: ["s:index:x"] }), step("1", "0", { removed: [rm("s:index:x")] })];
    const c = combineChanges(bs, 0, 2)!;
    expect([c.added, c.removed, c.modified, c.readded.has("s:index:x")]).toEqual([[], [], ["s:index:x"], true]);
  });

  it("counts by type, the most changed first", () => {
    const c = combineChanges(builds, 0, 4)!;
    expect(changesByType(c, (id) => id.split(":")[1])).toEqual([
      { type: "dashboard", added: 0, modified: 0, removed: 1 },
      { type: "index", added: 1, modified: 0, removed: 0 },
      { type: "macro", added: 0, modified: 1, removed: 0 },
      { type: "savedSearch", added: 0, modified: 1, removed: 0 },
    ]);
  });
});

describe("capability changes", () => {
  const step = (at: string, prev: string, c: Partial<BuildChanges>): BuildChanges =>
    ({ generatedAt: at, previousGeneratedAt: prev, added: [], modified: [], removed: [], details: {}, ...c });
  const nameOf = (id: string) => ({ type: id.split(":")[1], name: id.split(":")[2] });

  it("reads list items, recorded or worked out from whole lists", () => {
    expect(listChange({ key: "k", before: "x", after: "y", added: ["a"], removed: [] })).toEqual({ added: ["a"], removed: [] });
    expect(listChange({ key: "k", before: '["a","b"]', after: '["b","c"]' })).toEqual({ added: ["c"], removed: ["a"] });
    expect(listChange({ key: "k", before: '["a",', after: "x" })).toBeUndefined(); // cut short
    expect(listChange({ key: "k", before: "a", after: "b" })).toBeUndefined();
  });

  it("granted, taken away, inherited and defined", () => {
    const c = capabilityChanges({
      added: ["s:capability:my_cap"], removed: [{ id: "s:capability:old_cap", type: "capability", name: "old_cap" }],
      modified: ["s:role:analyst", "s:role:power", "s:macro:m"],
      details: {
        "s:role:analyst": [{ key: "properties.capabilities", added: ["edit_roles", "my_cap"], removed: ["schedule_search"] }],
        "s:role:power": [{ key: "properties.importedCapabilities", added: ["edit_roles"], removed: [] }, { key: "properties.srchJobsQuota", before: 3, after: 5 }],
        "s:macro:m": [{ key: "properties.capabilities", added: ["nonsense"] }],
      },
    }, nameOf);
    expect(c).toEqual([
      { capability: "edit_roles", granted: [{ role: "analyst", id: "s:role:analyst", inherited: false }, { role: "power", id: "s:role:power", inherited: true }], revoked: [] },
      { capability: "my_cap", granted: [{ role: "analyst", id: "s:role:analyst", inherited: false }], revoked: [], defined: "added" },
      { capability: "old_cap", granted: [], revoked: [], defined: "removed" },
      { capability: "schedule_search", granted: [], revoked: [{ role: "analyst", id: "s:role:analyst", inherited: false }] },
    ]);
  });

  it("granted then taken away again over a range is no change", () => {
    const builds = [
      step("3", "2", { modified: ["s:role:r"], details: { "s:role:r": [{ key: "properties.capabilities", added: [], removed: ["edit_user"] }] } }),
      step("2", "1", { modified: ["s:role:r"], details: { "s:role:r": [{ key: "properties.capabilities", added: ["edit_user", "list_users"], removed: [] }] } }),
    ];
    const c = combineChanges(builds, 0, 2)!;
    expect(c.details["s:role:r"]).toEqual([{ key: "properties.capabilities", before: undefined, after: undefined, added: ["list_users"], removed: [] }]);
    expect(combineChanges([builds[0], step("2", "1", { modified: ["s:role:r"], details: { "s:role:r": [{ key: "properties.capabilities", added: ["edit_user"], removed: [] }] } })], 0, 2)?.modified).toEqual([]);
  });

  it("a capability moved from a role's own list to inherited is one entry, last", () => {
    const c = capabilityChanges({ added: [], removed: [], modified: ["s:role:r"], details: { "s:role:r": [
      { key: "properties.capabilities", added: ["edit_roles"], removed: ["search"] },
      { key: "properties.importedCapabilities", added: ["search"], removed: [] },
    ] } }, (id) => ({ type: id.split(":")[1], name: id.split(":")[2] }));
    expect(c.map((x) => [x.capability, x.granted.map((g) => `${g.role}${g.moved ? " moved" : ""}`), x.revoked.length])).toEqual([
      ["edit_roles", ["r"], 0],
      ["search", ["r moved"], 0],
    ]);
  });
});

describe("relationship changes over builds", () => {
  it("adds counts up and drops a link gained then lost", async () => {
    const { combineRelationships } = await import("./changes");
    const b = (rels: unknown) => ({ generatedAt: "", previousGeneratedAt: "", added: [], modified: [], removed: [], details: {}, relationships: rels } as never);
    const link = { from: "r", type: "grantsAccess", to: "pci" };
    // newest first
    const builds = [
      b({ counts: { grantsAccess: { removed: 1 } }, added: [], removed: [link] }),
      b({ counts: { grantsAccess: { added: 2 } }, added: [link, { from: "r", type: "grantsAccess", to: "web" }], removed: [] }),
    ];
    const r = combineRelationships(builds, 0, 2)!;
    expect(r.counts.grantsAccess).toEqual({ added: 2, removed: 1 });
    expect(r.added).toEqual([{ from: "r", type: "grantsAccess", to: "web" }]);
    expect(r.removed).toEqual([]);
  });
});
