import { afterEach, describe, expect, it, vi } from "vitest";
import type { CatalogBundle } from "../generated/catalog";
import { scopedBundle } from "./CatalogContext";
import { Catalog, contentKey, withContentKey } from "./catalog";
import { catalogTables } from "./sql";
import { catalogDb, catalogKey } from "./sqlDb";

const bundle = (description: string): CatalogBundle => ({
  schemaVersion: "0.1.2", generatedAt: "2026-11-28T10:00:00Z", generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }, { id: "j", name: "j", kind: "splunkEnterprise" }],
  entities: [
    { id: "i:index:web", type: "index", name: "web", product: "splunk", instance: "i", annotations: { description } },
    { id: "j:index:web", type: "index", name: "web", product: "splunk", instance: "j" },
  ],
  edges: [],
});
const key = (b: CatalogBundle) => catalogKey(b, catalogTables(b));

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the SQL console's saved tables", () => {
  it("belong to the catalog's content, not only to when it was built and its size", () => {
    // annotated and published again: the same build time and counts, other descriptions
    const before = withContentKey(bundle("old"), "g1:aaa");
    const after = withContentKey(bundle("new"), "g2:bbb");
    expect(key(before)).not.toBe(key(after));
    expect(key(withContentKey(bundle("old"), "g1:aaa"))).toBe(key(before));
    // one stack of it: its own tables, and new ones when the catalog's content changes
    const scoped = scopedBundle(before, "i");
    expect(contentKey(scoped)).toBe("g1:aaa");
    expect(key(scoped)).not.toBe(key(before));
    expect(key(scopedBundle(after, "i"))).not.toBe(key(scoped));
  });

  it("stops the database of a catalog replaced while it is still opening", async () => {
    type Posted = { id: number; op: string };
    const workers: { terminated: boolean; posted: Posted[]; onmessage?: (ev: { data: unknown }) => void }[] = [];
    vi.stubGlobal("Worker", class {
      terminated = false;
      posted: Posted[] = [];
      onmessage?: (ev: { data: unknown }) => void;
      onerror?: unknown;
      constructor() { workers.push(this); }
      postMessage(m: Posted) { this.posted.push(m); } // never answers: still opening
      terminate() { this.terminated = true; }
    });
    const first = catalogDb(new Catalog(bundle("a")));
    expect(workers).toHaveLength(1);
    // e.g. the scope switched, or the catalog was loaded again, before the first opened
    const second = catalogDb(new Catalog(bundle("b")));
    expect(workers[0].terminated).toBe(true); // lets go of the browser's storage for the next
    await expect(first).rejects.toThrow();
    await vi.waitFor(() => expect(workers[1]?.posted[0]?.op).toBe("open"));
    expect(workers[1].terminated).toBe(false);
    workers[1].onmessage!({ data: { id: workers[1].posted[0].id, ok: true, value: { saved: true, loaded: {}, indexed: [] } } });
    expect((await second).storage()).toEqual({ saved: true, memoryReason: undefined, reopened: false });
  });
});
