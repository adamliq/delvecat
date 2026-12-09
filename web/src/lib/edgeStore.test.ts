import { describe, expect, it } from "vitest";
import type { CatalogBundle, Edge } from "../generated/catalog";
import { Catalog, compactEdges, expandEdges, inlineShards } from "./catalog";
import { attachEdges, edgeCount, edgeStoreOf, EdgeStore, EdgeStoreBuilder, rebundle } from "./edgeStore";

const edges: Edge[] = [
  { from: "i:savedSearch:s1", to: "i:index:main", type: "reads", origin: "spl" },
  { from: "i:host:h1", to: "i:index:main", type: "feeds" },
  { from: "i:index:main", to: "i:sourcetype:st", type: "contains", origin: "config" },
  { from: "i:host:h1", to: "i:index:other", type: "feeds" },
];

const bundle = (es: Edge[]): CatalogBundle => ({
  schemaVersion: "0.1.2",
  generatedAt: "2026-01-01T00:00:00Z",
  generator: { name: "t", version: "0" },
  instances: [{ id: "i", name: "i", kind: "splunkEnterprise" }],
  entities: ["i:savedSearch:s1", "i:index:main", "i:sourcetype:st", "i:host:h1"].map((id) => {
    const [instance, type, name] = id.split(":");
    return { id, instance, type, name, product: "splunk" } as CatalogBundle["entities"][number];
  }),
  edges: es,
} as CatalogBundle);

describe("EdgeStore", () => {
  it("holds the same relationships as the objects, from objects or a stored table", () => {
    expect(EdgeStore.fromEdges(edges).toArray()).toEqual(edges);
    expect(EdgeStore.fromTable(compactEdges(edges)).toArray()).toEqual(edges);
    expect(expandEdges(EdgeStore.fromEdges(edges).toTable())).toEqual(edges);
    const s = EdgeStore.fromEdges(edges);
    expect(s.edge(1)).toEqual({ from: "i:host:h1", to: "i:index:main", type: "feeds" });
    expect("origin" in s.edge(1)).toBe(false);
  });

  it("numbers ids once across parts, in the order given", () => {
    const b = new EdgeStoreBuilder();
    const second = b.chunkOfTable(compactEdges(edges.slice(2)));
    const first = b.chunkOfEdges(edges.slice(0, 2));
    const s = b.finish([first, second]);
    expect(s.toArray()).toEqual(edges);
    expect(new Set(s.ids).size).toBe(s.ids.length);
  });

  it("filters and appends", () => {
    const s = EdgeStore.fromEdges(edges);
    expect(s.filter((p) => s.typeNames[s.typeOf[p]] === "feeds").toArray()).toEqual([edges[1], edges[3]]);
    const more: Edge = { from: "i:new:x", to: "i:index:main", type: "uses", origin: "inferred" };
    expect(s.concat([more]).toArray()).toEqual([...edges, more]);
    expect(s.length).toBe(4); // unchanged
  });

  it("refuses a damaged table", () => {
    expect(() => EdgeStore.fromTable({ ids: ["a"], types: ["reads"], origins: [], rows: [0, 5, 0, -1] })).toThrow(/damaged/);
    expect(() => EdgeStore.fromTable({ ids: ["a"], types: ["reads"], origins: [], rows: [0, 0, 0] })).toThrow(/damaged/);
  });
});

describe("a bundle's relationships", () => {
  it("are made into an array only when read, and kept as numbers by rebundle", () => {
    const b = bundle([]);
    const store = EdgeStore.fromEdges(edges);
    attachEdges(b, store);
    expect(edgeStoreOf(b)).toBe(store);
    expect(edgeCount(b)).toBe(4);
    const copy = rebundle(b, { entities: b.entities.slice(1) });
    expect(edgeStoreOf(copy)).toBe(store);
    expect(copy.entities).toHaveLength(3);
    expect(b.edges).toEqual(edges);
    expect(copy.edges).toEqual(edges);
    // Setting edges replaces them.
    copy.edges = [edges[0]];
    expect(edgeStoreOf(copy).toArray()).toEqual([edges[0]]);
    expect(JSON.parse(JSON.stringify(b)).edges).toEqual(edges);
  });

  it("gives a catalog the same relationships, loaded as a table or as objects", async () => {
    const plain = new Catalog(bundle(edges));
    const body = new TextEncoder().encode(JSON.stringify({ edgeTable: compactEdges(edges) }));
    const digest = await crypto.subtle.digest("SHA-256", body);
    const sha256 = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const manifest = { ...bundle([]), shards: [{ kind: "edges", path: "e.json", sha256, count: 4 }] } as unknown as CatalogBundle;
    const loaded = new Catalog(await inlineShards(manifest, async () => body.buffer.slice(0) as ArrayBuffer));
    for (const c of [plain, loaded]) {
      expect(c.edgesFrom("i:host:h1")).toEqual([edges[1], edges[3]]);
      expect(c.edgesTo("i:index:main")).toEqual([edges[0], edges[1]]);
      const links: string[] = [];
      c.eachLink("i:index:main", false, (t, e, id) => { links.push(`${t} ${id} ${e?.type}`); });
      expect(links).toEqual(["reads i:savedSearch:s1 savedSearch", "feeds i:host:h1 host"]);
      // An end that is an object holds the object's own id string.
      expect(c.edges.ids.includes("i:index:other")).toBe(true);
    }
    expect(loaded.bundle.edges).toEqual(edges);
  });
});

describe("progress while opening", () => {
  it("reports reading the files and preparing, rising to the end", async () => {
    const body = new TextEncoder().encode(JSON.stringify({ edgeTable: compactEdges(edges) }));
    const digest = await crypto.subtle.digest("SHA-256", body);
    const sha256 = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const manifest = { ...bundle([]), shards: [{ kind: "edges", path: "e.json", sha256, count: 4 }] } as unknown as CatalogBundle;
    const seen: [number, number, number][] = [];
    const loaded = await inlineShards(manifest, async () => body.buffer.slice(0) as ArrayBuffer, undefined, (s, d, f) => { seen.push([s, d, f]); });
    expect(seen.length).toBeGreaterThan(1);
    expect(seen.map(([s]) => s)).toEqual([...seen.map(([s]) => s)].sort((a, b) => a - b));
    expect(seen.at(-1)).toEqual([1, 1, 1]);
    const shares: number[] = [];
    await Catalog.load(loaded, (s) => shares.push(s));
    expect(shares.every((s, i) => s >= 0 && s <= 1 && (i === 0 || s >= shares[i - 1]))).toBe(true);
  });
});
