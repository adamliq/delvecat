import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearCachedCatalog, readCachedCatalog, writeCachedCatalog } from "./browserCache";

const bytes = (s: string) => new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;

// Puts a record straight into the store, as an older version of the app left it.
function putRaw(value: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("delvecat", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("catalog");
    req.onerror = () => reject(req.error);
    req.onsuccess = () => {
      const db = req.result;
      const tx = db.transaction("catalog", "readwrite");
      tx.objectStore("catalog").put(value, "published");
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => reject(tx.error);
    };
  });
}

describe("browserCache: the catalog kept in this browser", () => {
  beforeEach(() => {
    // A fresh, empty IndexedDB for each test.
    vi.stubGlobal("indexedDB", new IDBFactory());
  });
  afterEach(() => vi.unstubAllGlobals());

  it("has nothing before a copy is written", async () => {
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
  });

  it("gives the copy back only for the same generation and checksum", async () => {
    await writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes('{"a":1}') });
    const hit = await readCachedCatalog("g1", "abc");
    expect(new TextDecoder().decode(hit?.json)).toBe('{"a":1}');
    expect(hit?.bytes).toBeUndefined();
    expect(await readCachedCatalog("g2", "abc")).toBeNull();
    expect(await readCachedCatalog("g1", "other")).toBeNull();
  });

  it("keeps one copy: a new build replaces the old one", async () => {
    await writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes("1") });
    await writeCachedCatalog({ generation: "g2", sha256: "def", json: bytes("2") });
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
    expect(new TextDecoder().decode((await readCachedCatalog("g2", "def"))?.json)).toBe("2");
  });

  it("keeps the compressed bytes when no JSON is given", async () => {
    await writeCachedCatalog({ generation: "g1", sha256: "abc", bytes: bytes("gz") });
    const hit = await readCachedCatalog("g1", "abc");
    expect(hit).not.toBeNull();
    expect(new TextDecoder().decode(hit?.bytes)).toBe("gz");
    expect(hit?.json).toBeUndefined();
  });

  it("falls back to the compressed bytes when the JSON is refused (e.g. over the quota)", async () => {
    const put = IDBObjectStore.prototype.put;
    const spy = vi.spyOn(IDBObjectStore.prototype, "put").mockImplementation(function (this: IDBObjectStore, value: unknown, key?: IDBValidKey) {
      if ((value as { json?: unknown }).json) throw new DOMException("over the quota", "QuotaExceededError");
      return put.call(this, value, key);
    });
    try {
      await writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes("big"), bytes: bytes("small") });
    } finally {
      spy.mockRestore();
    }
    const hit = await readCachedCatalog("g1", "abc");
    expect(hit?.json).toBeUndefined();
    expect(new TextDecoder().decode(hit?.bytes)).toBe("small");
  });

  it("never stores the old text form, but still reads a copy kept by version 0.43", async () => {
    await writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes("j"), text: "old" });
    expect((await readCachedCatalog("g1", "abc"))?.text).toBeUndefined();
    await putRaw({ generation: "g0", sha256: "old", text: '{"old":true}' });
    expect(await readCachedCatalog("g0", "old")).toEqual({ text: '{"old":true}' });
  });

  it("a copy with neither JSON nor bytes counts as none", async () => {
    await putRaw({ generation: "g1", sha256: "abc" });
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
  });

  it("clear removes the copy and the SQL console's saved database", async () => {
    const removeEntry = vi.fn(async () => {});
    vi.stubGlobal("navigator", { storage: { getDirectory: async () => ({ removeEntry }) } });
    await writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes("1") });
    await clearCachedCatalog();
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
    expect(removeEntry).toHaveBeenCalledWith(".delvecat-sql", { recursive: true });
  });

  it("is best effort: no IndexedDB (or blocked storage) means no copy, and no error", async () => {
    vi.stubGlobal("indexedDB", undefined);
    vi.stubGlobal("navigator", {});
    await expect(writeCachedCatalog({ generation: "g1", sha256: "abc", json: bytes("1") })).resolves.toBeUndefined();
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
    await expect(clearCachedCatalog()).resolves.toBeUndefined();
    vi.stubGlobal("indexedDB", { open: () => { throw new Error("blocked"); } });
    expect(await readCachedCatalog("g1", "abc")).toBeNull();
  });
});
