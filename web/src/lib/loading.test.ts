import { describe, expect, it } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { BundleError, inlineShards, parseBundleBytesAsync, SHARD_CONCURRENCY } from "./catalog";
import { parseJsonBytesAsync } from "./bigJson";
import { mapLimited } from "./limited";
import { isMac, isPaletteKey, isSearchKey, paletteKeyLabel } from "./keys";
import { titleFor } from "./pageHeading";

const enc = new TextEncoder();
const tick = () => new Promise<void>((r) => setTimeout(r, 0));

describe("mapLimited", () => {
  it("keeps the items' order whatever order they finish in, never more than the limit at once", async () => {
    let running = 0;
    let most = 0;
    const out = await mapLimited([50, 10, 30, 0, 20, 5], 3, async (ms, i) => {
      running++;
      most = Math.max(most, running);
      await new Promise((r) => setTimeout(r, ms));
      running--;
      return i * 10;
    });
    expect(out).toEqual([0, 10, 20, 30, 40, 50]);
    expect(most).toBe(3);
  });

  it("starts nothing more after a failure, and rejects with it", async () => {
    const started: number[] = [];
    const run = mapLimited([1, 2, 3, 4, 5], 2, async (n) => {
      started.push(n);
      await tick();
      if (n === 1) throw new Error("bad shard");
      await tick();
      return n;
    });
    await expect(run).rejects.toThrow("bad shard");
    await tick();
    expect(started.length).toBeLessThan(5);
  });

  it("stops once aborted (a newer load)", async () => {
    const ctrl = new AbortController();
    const started: number[] = [];
    const run = mapLimited([1, 2, 3, 4, 5, 6], 2, async (n) => {
      started.push(n);
      if (n === 2) ctrl.abort();
      await tick();
      return n;
    }, ctrl.signal);
    await expect(run).rejects.toThrow();
    expect(started).toEqual([1, 2]);
  });

  it("handles no items", async () => {
    expect(await mapLimited([], 3, async () => 1)).toEqual([]);
  });
});

describe("reading a catalog without freezing the page", () => {
  const bundle = {
    schemaVersion: "0.1.2", generatedAt: "2026-11-01T00:00:00Z", generator: { name: "t", version: "0" },
    instances: [{ id: "i", name: "i", kind: "splunkCloud" }],
    entities: Array.from({ length: 2000 }, (_, k) => ({ id: `i:index:x${k}`, type: "index", name: `x${k}`, product: "splunk", instance: "i" })),
    edges: [],
  };

  it("parseBundleBytesAsync reads a single-file catalog a part at a time", async () => {
    const b = await parseBundleBytesAsync(enc.encode(JSON.stringify(bundle)));
    expect(b.entities).toHaveLength(2000);
    await expect(parseBundleBytesAsync(enc.encode("not json"))).rejects.toThrow(BundleError);
  });

  it("parseJsonBytesAsync stops at the next pause once aborted", async () => {
    const ctrl = new AbortController();
    const big = enc.encode(JSON.stringify({ items: Array.from({ length: 20_000 }, (_, k) => ({ k, pad: "x".repeat(40) })) }));
    const run = parseJsonBytesAsync(big, 64 * 1024, ctrl.signal);
    ctrl.abort();
    await expect(run).rejects.toThrow();
  });

  it("inlineShards reads a few shards at a time, in the manifest's order", async () => {
    const shards = Array.from({ length: 8 }, (_, k) => ({ path: `entities/${k}.json`, kind: "entities" as const, count: 1, sha256: "" }));
    const body = (k: number) => JSON.stringify({ entities: [{ id: `i:index:s${k}`, type: "index", name: `s${k}`, product: "splunk", instance: "i" }] });
    let running = 0;
    let most = 0;
    const m = { ...bundle, entities: [], shards } as unknown as CatalogBundle;
    // sha256 "" never matches a real digest: skip the check by giving the digest of each body.
    for (const [k, s] of shards.entries()) {
      const d = await crypto.subtle.digest("SHA-256", enc.encode(body(k)));
      s.sha256 = [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    const b = await inlineShards(m, async (s) => {
      running++;
      most = Math.max(most, running);
      const k = Number(s.path.match(/\d+/)![0]);
      await new Promise((r) => setTimeout(r, (8 - k) * 3)); // later shards finish first
      running--;
      return enc.encode(body(k)).buffer as ArrayBuffer;
    });
    expect(b.entities.map((e) => e.name)).toEqual(shards.map((_, k) => `s${k}`));
    expect(most).toBe(SHARD_CONCURRENCY);
  });

  it("inlineShards reads no more shards once aborted", async () => {
    const shards = Array.from({ length: 6 }, (_, k) => ({ path: `e${k}.json`, kind: "entities" as const, count: 0, sha256: "" }));
    const ctrl = new AbortController();
    let reads = 0;
    const run = inlineShards({ ...bundle, entities: [], shards } as unknown as CatalogBundle, async () => {
      reads++;
      ctrl.abort();
      await tick();
      return enc.encode('{"entities": []}').buffer as ArrayBuffer;
    }, ctrl.signal);
    await expect(run).rejects.toThrow();
    expect(reads).toBe(1); // the others never started
  });
});

describe("keyboard shortcuts", () => {
  const key = (k: string, mods: Partial<Record<"ctrlKey" | "metaKey" | "altKey" | "shiftKey" | "defaultPrevented", boolean>> = {}) =>
    ({ key: k, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, defaultPrevented: false, ...mods });

  it("knows a Mac by its platform", () => {
    expect(isMac({ platform: "MacIntel" })).toBe(true);
    expect(isMac({ userAgentData: { platform: "macOS" } })).toBe(true);
    expect(isMac({ platform: "Win32" })).toBe(false);
    expect(isMac({ platform: "Linux x86_64" })).toBe(false);
    expect(paletteKeyLabel(true)).toBe("⌘K");
    expect(paletteKeyLabel(false)).toBe("Ctrl+K");
  });

  it("Go to: ⌘K on a Mac (Ctrl+K edits text there), Ctrl+K elsewhere, not when already handled", () => {
    expect(isPaletteKey(key("k", { metaKey: true }), true)).toBe(true);
    expect(isPaletteKey(key("k", { ctrlKey: true }), true)).toBe(false);
    expect(isPaletteKey(key("k", { ctrlKey: true }), false)).toBe(true);
    expect(isPaletteKey(key("K", { ctrlKey: true }), false)).toBe(true);
    expect(isPaletteKey(key("k", { ctrlKey: true, defaultPrevented: true }), false)).toBe(false);
    expect(isPaletteKey(key("k", { ctrlKey: true, altKey: true }), false)).toBe(false);
    expect(isPaletteKey(key("j", { ctrlKey: true }), false)).toBe(false);
  });

  it('"/" to search: not while typing, with Alt, or when already handled', () => {
    expect(isSearchKey(key("/"), false)).toBe(true);
    expect(isSearchKey(key("/"), true)).toBe(false);
    expect(isSearchKey(key("/", { altKey: true }), false)).toBe(false);
    expect(isSearchKey(key("/", { defaultPrevented: true }), false)).toBe(false);
    expect(isSearchKey(key("/", { ctrlKey: true }), false)).toBe(false);
  });
});

describe("the tab title", () => {
  it("follows the page's heading", () => {
    expect(titleFor("Health")).toBe("Health · Licoryx Delvecat");
    expect(titleFor("  Data\n   flow ")).toBe("Data flow · Licoryx Delvecat");
    expect(titleFor("")).toBe("Licoryx Delvecat");
    expect(titleFor(undefined)).toBe("Licoryx Delvecat");
  });
});
