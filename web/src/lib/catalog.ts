import type { CatalogBundle, Edge, Entity, EntityType, Product } from "../generated/catalog";
import { parseJsonBytes, parseJsonBytesAsync, TooLargeJson } from "./bigJson";
import { attachEdges, type EdgeChunk, type EdgeStore, edgeStoreOf, EdgeStoreBuilder, type EdgeTable, rebundle } from "./edgeStore";
import { mapLimited, throwIfAborted } from "./limited";

/** @internal Exported for its tests: production code does not call it (knip --production). */
export type { EdgeTable } from "./edgeStore";

export class BundleError extends Error {}

type Stored = CatalogBundle & { edgeTable?: EdgeTable; modelVersion?: string };

/**
 * Expand an edge table into edges, appended to ``out`` (a loop: millions of items).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function expandEdges(t: EdgeTable, out: Edge[] = []): Edge[] {
  if (t.rows.length % 4) throw new BundleError("The catalog's relationships are damaged (edgeTable).");
  expandRows(t, out, 0, t.rows.length);
  return out;
}

function expandRows(t: EdgeTable, out: Edge[], start: number, end: number) {
  for (let i = start; i < end; i += 4) {
    const o = t.rows[i + 3];
    const e: Edge = { from: t.ids[t.rows[i]], to: t.ids[t.rows[i + 1]], type: t.types[t.rows[i + 2]] };
    if (o >= 0) e.origin = t.origins[o] as Edge["origin"];
    out.push(e);
  }
}

/**
 * The compact stored form of edges (what Export writes).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function compactEdges(edges: Edge[]): EdgeTable {
  const ids = new Map<string, number>();
  const types = new Map<string, number>();
  const origins = new Map<string, number>();
  const at = (m: Map<string, number>, k: string) => {
    let i = m.get(k);
    if (i === undefined) m.set(k, (i = m.size));
    return i;
  };
  const rows: number[] = [];
  for (const e of edges) rows.push(at(ids, e.from), at(ids, e.to), at(types, e.type), e.origin ? at(origins, e.origin) : -1);
  return { ids: [...ids.keys()], types: [...types.keys()] as Edge["type"][], origins: [...origins.keys()], rows };
}

/** A stored catalog in its in-memory form (in place): its edgeTable becomes its
 * relationships, held as numbers (edgeStore). */
export function expandBundle(b: CatalogBundle): CatalogBundle {
  const s = b as Stored;
  if (s.edgeTable) {
    const table = s.edgeTable;
    delete s.edgeTable;
    attachEdges(s, storeOf(s.edges ?? [], [table]));
  }
  // A sharded manifest says 0.2 with its edges still in shard files: once read, it is 0.1.
  if (s.modelVersion || s.schemaVersion.startsWith("0.2.")) {
    s.schemaVersion = s.modelVersion ?? "0.1.2";
    delete s.modelVersion;
  }
  return s;
}

const contentKeys = new WeakMap<CatalogBundle, string>();

/** What a loaded catalog's content is: the published copy (generation and hash) in Splunk,
 * a fingerprint of the files read otherwise; undefined for a catalog not loaded that way.
 * A catalog annotated and published again keeps its build time and size, not this. */
export const contentKey = (b: CatalogBundle): string | undefined => contentKeys.get(b);

export function withContentKey<T extends CatalogBundle>(b: T, key: string | undefined): T {
  if (key) contentKeys.set(b, key);
  return b;
}

/** A quick fingerprint of bytes (not a cryptographic hash), every byte counting: four at a
 * time, so a large catalog file takes a fraction of a second. */
export function fingerprint(bytes: Uint8Array): string {
  if (bytes.byteOffset % 4) bytes = bytes.slice(); // words are read from a 4-byte boundary
  let a = 0x9747b28c ^ bytes.length;
  let b = 0x811c9dc5;
  const mix = (w: number) => {
    let k = Math.imul(w, 0xcc9e2d51);
    k = Math.imul((k << 15) | (k >>> 17), 0x1b873593);
    a ^= k;
    a = (Math.imul((a << 13) | (a >>> 19), 5) + 0xe6546b64) | 0;
    b = Math.imul(b ^ w, 0x85ebca6b);
    b = (b << 13) | (b >>> 19);
  };
  const words = bytes.length >>> 2;
  const view = new Uint32Array(bytes.buffer, bytes.byteOffset, words);
  for (let i = 0; i < words; i++) mix(view[i]);
  for (let i = words * 4; i < bytes.length; i++) mix(bytes[i]);
  const fmix = (h: number) => {
    h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
    h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
    return ((h ^ (h >>> 16)) >>> 0).toString(16).padStart(8, "0");
  };
  return `${fmix(a)}${fmix(b)}-${bytes.length}`;
}

/** Light structural check; full validation happens in delvecat-ingest. */
export function parseBundle(text: string): CatalogBundle {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new BundleError("File is not valid JSON.");
  }
  return checkBundle(data);
}

/** The same from UTF-8 bytes, however large: a catalog of a million objects is more JSON
 * than a browser will hold in one string.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function parseBundleBytes(bytes: Uint8Array): CatalogBundle {
  let data: unknown;
  try {
    data = parseJsonBytes(bytes);
  } catch (e) {
    throw new BundleError(e instanceof TooLargeJson ? e.message : "File is not valid JSON.");
  }
  return checkBundle(data);
}

/** parseBundleBytes a few MB at a time with pauses between (parseJsonBytesAsync), so a large
 * single-file catalog does not freeze the page while it is read, and stops once ``signal``
 * is aborted. */
export async function parseBundleBytesAsync(bytes: Uint8Array, signal?: AbortSignal): Promise<CatalogBundle> {
  let data: unknown;
  try {
    data = await parseJsonBytesAsync(bytes, undefined, signal);
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new BundleError(e instanceof TooLargeJson ? e.message : "File is not valid JSON.");
  }
  return checkBundle(data);
}

function checkBundle(data: unknown): CatalogBundle {
  const b = data as Partial<CatalogBundle>;
  if (!b || typeof b !== "object" || typeof b.schemaVersion !== "string") {
    throw new BundleError("Not a Licoryx Delvecat bundle (missing schemaVersion).");
  }
  if (!/^0\.[12]\.\d+$/.test(b.schemaVersion)) {
    throw new BundleError(`Unsupported schema version ${b.schemaVersion}. Update Licoryx Delvecat.`);
  }
  if (!Array.isArray(b.edges) && (b as Stored).edgeTable) (b as Stored).edges = [];
  if (!Array.isArray(b.entities) || !Array.isArray(b.edges) || !Array.isArray(b.instances)) {
    throw new BundleError("Bundle is missing entities, edges or instances.");
  }
  return normalise(expandBundle(b as CatalogBundle));
}

/** Objects every page can rely on, whatever a file or another stack sent: an id, a type and
 * a name that are strings, and properties that are an object (a catalog off its schema would
 * otherwise break the pages that read them). Objects without an id are left out. */
function normalise(b: CatalogBundle): CatalogBundle {
  let bad = false;
  for (const e of b.entities) {
    if (!e || typeof e.id !== "string" || typeof e.type !== "string" || typeof e.name !== "string" || !e.name
      || (e.properties != null && (typeof e.properties !== "object" || Array.isArray(e.properties)))) { bad = true; break; }
  }
  if (!bad) return b;
  const entities = b.entities.filter((e) => e && typeof e.id === "string" && e.id).map((e) => {
    const fixed = { ...e } as Entity & Record<string, unknown>;
    if (typeof fixed.type !== "string") (fixed as Record<string, unknown>).type = "unknown";
    if (typeof fixed.name !== "string" || !fixed.name) fixed.name = e.id.split(":").slice(2).join(":") || e.id;
    if (fixed.properties != null && (typeof fixed.properties !== "object" || Array.isArray(fixed.properties))) delete (fixed as Record<string, unknown>).properties;
    return fixed as Entity;
  });
  return rebundle(b, { entities });
}

/** A store of ``edges`` followed by these tables' relationships. */
function storeOf(edges: readonly Edge[], tables: EdgeTable[]): EdgeStore {
  const b = new EdgeStoreBuilder();
  const chunks = [b.chunkOfEdges(edges)];
  try {
    for (const t of tables) chunks.push(b.chunkOfTable(t));
  } catch {
    throw new BundleError("The catalog's relationships are damaged (edgeTable).");
  }
  return b.finish(chunks);
}

interface Prepared {
  byId: Map<string, Entity>;
  store: EdgeStore;
  num: Map<string, number>;
  outStart: Int32Array;
  outPos: Int32Array;
  inStart: Int32Array;
  inPos: Int32Array;
  entityAt: (Entity | undefined)[];
  /** Each relationship's ends, as numbers (num). */
  from: Int32Array;
  to: Int32Array;
  /** Each relationship's type, as its position in ``typeNames``. */
  typeOf: Uint8Array | Uint16Array;
  typeNames: string[];
}

/** Relationship lists kept per direction (see listOf). */
const LIST_CACHE = 50_000;
/** ... and at most this many relationships in them. */
const LIST_EDGES = 300_000;

/** Work done between pauses by Catalog.load (objects or relationships). */
const PREPARE_STEP = 50_000;
const runToEnd = <T,>(g: Generator<void, T>): T => { for (;;) { const r = g.next(); if (r.done) return r.value; } };

/** Builds the lookups of a catalog, yielding every PREPARE_STEP items (Catalog.load pauses there). */
function* prepare(bundle: CatalogBundle): Generator<void, Prepared> {
  const byId = new Map<string, Entity>();
  const ents = bundle.entities;
  for (let i = 0; i < ents.length; i++) {
    byId.set(ents[i].id, ents[i]);
    if (i % PREPARE_STEP === PREPARE_STEP - 1) yield;
  }
  // The relationships as numbers (loaded that way, or made from bundle.edges once).
  const store = edgeStoreOf(bundle);
  const { from, to, typeOf, ids } = store;
  const edges = { length: store.length };
  const n = ids.length;
  // Each end's number, and the object it is (walks over relationships get the object at the
  // other end without looking its id up). An end that is an object takes the object's own
  // id string: the files hold a copy of each id, and only one is kept.
  const num = new Map<string, number>();
  const entityAt = new Array<Entity | undefined>(n);
  for (let i = 0; i < n; i++) {
    const e = byId.get(ids[i]);
    if (e) ids[i] = e.id;
    num.set(ids[i], i);
    entityAt[i] = e;
    if (i % PREPARE_STEP === PREPARE_STEP - 1) yield;
  }
  const outStart = new Int32Array(n + 1);
  const inStart = new Int32Array(n + 1);
  for (let i = 0; i < edges.length; i++) {
    outStart[from[i] + 1]++;
    inStart[to[i] + 1]++;
    if (i % (PREPARE_STEP * 5) === PREPARE_STEP * 5 - 1) yield;
  }
  for (let i = 0; i < n; i++) {
    outStart[i + 1] += outStart[i];
    inStart[i + 1] += inStart[i];
  }
  yield;
  const outPos = new Int32Array(edges.length);
  const inPos = new Int32Array(edges.length);
  const o = outStart.slice(0, n);
  const k = inStart.slice(0, n);
  for (let i = 0; i < edges.length; i++) {
    outPos[o[from[i]]++] = i; // in relationship order, as before
    inPos[k[to[i]]++] = i;
    if (i % (PREPARE_STEP * 5) === PREPARE_STEP * 5 - 1) yield;
  }
  return { byId, store, num, entityAt, outStart, outPos, inStart, inPos, from, to, typeOf, typeNames: store.typeNames };
}

export class Catalog {
  readonly byId: Map<string, Entity>;
  // Relationships by object, compactly: each id numbered once, and for each number the
  // positions of its outgoing and incoming relationships in the store (two passes over
  // the relationships, no list per object: 2.5x faster to build for millions of them).
  // An object's list of Edge objects is made the first time it is asked for.
  /** The relationships, as numbers (see EdgeStore). */
  readonly edges: EdgeStore;
  private readonly num: Map<string, number>;
  private readonly outStart: Int32Array;
  private readonly outPos: Int32Array;
  private readonly inStart: Int32Array;
  private readonly inPos: Int32Array;
  private readonly fromNum: Int32Array;
  private readonly toNum: Int32Array;
  private readonly typeOf: Uint8Array | Uint16Array;
  private readonly typeNames: string[];
  private readonly outCache = new Map<number, Edge[]>();
  /** Relationships in the cached lists (both ways). */
  private cached = 0;
  private readonly inCache = new Map<number, Edge[]>();

  constructor(readonly bundle: CatalogBundle, prepared?: Prepared) {
    const p = prepared ?? runToEnd(prepare(bundle));
    this.byId = p.byId;
    this.edges = p.store;
    this.num = p.num;
    this.outStart = p.outStart;
    this.outPos = p.outPos;
    this.inStart = p.inStart;
    this.inPos = p.inPos;
    this.entityAt = p.entityAt;
    this.fromNum = p.from;
    this.toNum = p.to;
    this.typeOf = p.typeOf;
    this.typeNames = p.typeNames;
  }

  /** The same catalog, built a part at a time with pauses between, so a large one does not
   * freeze the page while it is made ready (hundreds of milliseconds at 2 million links). */
  static async load(bundle: CatalogBundle): Promise<Catalog> {
    const run = prepare(bundle);
    for (;;) {
      const r = run.next();
      if (r.done) return new Catalog(bundle, r.value);
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    }
  }

  private listOf(id: string, start: Int32Array, pos: Int32Array, cache: Map<number, Edge[]>): Edge[] {
    const i = this.num.get(id);
    if (i === undefined) return [];
    let list = cache.get(i);
    if (!list) {
      list = [];
      for (let j = start[i]; j < start[i + 1]; j++) list.push(this.edges.edge(pos[j]));
      // Kept for objects asked about again, but not without end: a query over 100,000
      // objects would keep 100,000 lists (memory the page then spends time collecting).
      // Bounded by relationships too: each list holds objects made for it.
      if (cache.size >= LIST_CACHE || this.cached > LIST_EDGES) {
        this.outCache.clear();
        this.inCache.clear();
        this.cached = 0;
      }
      cache.set(i, list);
      this.cached += list.length;
    }
    return list;
  }

  get entities(): Entity[] {
    return this.bundle.entities;
  }

  edgesFrom(id: string): Edge[] {
    return this.listOf(id, this.outStart, this.outPos, this.outCache);
  }

  edgesTo(id: string): Edge[] {
    return this.listOf(id, this.inStart, this.inPos, this.inCache);
  }

  /** Objects by number (num). */
  private readonly entityAt: (Entity | undefined)[];

  /** Each relationship of an object one way (``out``: from it), with the object at its other
   * end (undefined if not in the catalog), without making a list (a query walks millions):
   * ``f`` returns false to stop. False if it was stopped. */
  eachEdge(id: string, out: boolean, f: (e: Edge, other: Entity | undefined) => boolean | void): boolean {
    const i = this.num.get(id);
    if (i === undefined) return true;
    const start = out ? this.outStart : this.inStart, pos = out ? this.outPos : this.inPos;
    return this.visit(start[i], start[i + 1], pos, out, f);
  }

  private visit(a: number, z: number, pos: Int32Array, out: boolean, f: (e: Edge, other: Entity | undefined) => boolean | void): boolean {
    const edges = this.edges, ends = out ? this.toNum : this.fromNum, at = this.entityAt;
    for (let j = a; j < z; j++) {
      const p = pos[j];
      if (f(edges.edge(p), at[ends[p]]) === false) return false;
    }
    return true;
  }

  /** Per relationship type and direction, made when first asked for: the positions of each
   * object's relationships of that type (as outStart/outPos), so a query for one type does not
   * look through the others (an index has a million feeds from hosts, and few reads). */
  private readonly byEdgeType = new Map<string, { start: Int32Array; pos: Int32Array }>();
  private typedIndex(type: string, out: boolean) {
    const key = `${out ? ">" : "<"}${type}`;
    let t = this.byEdgeType.get(key);
    if (t) return t;
    const start0 = out ? this.outStart : this.inStart, pos0 = out ? this.outPos : this.inPos, typeOf = this.typeOf;
    const code = this.typeNames.indexOf(type);
    const n = start0.length - 1;
    const start = new Int32Array(n + 1);
    let c = 0;
    if (code >= 0) {
      for (let i = 0; i < n; i++) {
        start[i] = c;
        for (let j = start0[i]; j < start0[i + 1]; j++) if (typeOf[pos0[j]] === code) c++;
      }
    }
    start[n] = c;
    const pos = new Int32Array(c);
    c = 0;
    if (code >= 0) for (let j = 0; j < pos0.length; j++) if (typeOf[pos0[j]] === code) pos[c++] = pos0[j];
    this.byEdgeType.set(key, (t = { start, pos }));
    return t;
  }

  /** eachEdge for the relationships of one type only, in the same order. */
  eachEdgeOfType(id: string, out: boolean, type: string, f: (e: Edge, other: Entity | undefined) => boolean | void): boolean {
    const i = this.num.get(id);
    if (i === undefined) return true;
    const { start, pos } = this.typedIndex(type, out);
    return this.visit(start[i], start[i + 1], pos, out, f);
  }

  /** How many relationships of one type an object has one way: no walk, no allocation. */
  countOfType(id: string, out: boolean, type: string): number {
    const i = this.num.get(id);
    if (i === undefined) return 0;
    const { start } = this.typedIndex(type, out);
    return start[i + 1] - start[i];
  }

  /** Each relationship of an object one way (``out``: from it), as its type and the object
   * (or id) at the other end: no Edge object is made, for walks over hosts by the tens of
   * thousands. ``f`` returns false to stop; false if it was stopped. */
  eachLink(id: string, out: boolean, f: (type: Edge["type"], other: Entity | undefined, otherId: string) => boolean | void): boolean {
    const i = this.num.get(id);
    if (i === undefined) return true;
    const start = out ? this.outStart : this.inStart, pos = out ? this.outPos : this.inPos;
    const ends = out ? this.toNum : this.fromNum, at = this.entityAt, { ids, typeOf, typeNames } = this.edges;
    for (let j = start[i]; j < start[i + 1]; j++) {
      const p = pos[j], o = ends[p];
      if (f(typeNames[typeOf[p]], at[o], ids[o]) === false) return false;
    }
    return true;
  }

  /** An object's (or relationship end's) number in ``edges`` (undefined: in no relationship). */
  numberOf(id: string): number | undefined {
    return this.num.get(id);
  }

  /** The object with this number (undefined: an end that is not an object). */
  entityOfNumber(n: number): Entity | undefined {
    return this.entityAt[n];
  }

  /** The relationship types in the catalog. */
  edgeTypes(): string[] {
    return this.typeNames;
  }

  /** How many relationships an object has, both ways (edgesFrom + edgesTo), without making
   * their lists: an index can have tens of thousands. */
  edgeCount(id: string): number {
    const i = this.num.get(id);
    return i === undefined ? 0 : this.outStart[i + 1] - this.outStart[i] + this.inStart[i + 1] - this.inStart[i];
  }

  private named = new Map<string, Map<string, Entity[]>>();
  private typed?: Map<string, Entity[]>;

  /** Objects of a type with this name on an instance (indexed per type, on first use:
   * looking up custom commands does not index a million other objects). */
  find(instance: string, type: string, name: string): Entity[] {
    let byName = this.named.get(type);
    if (!byName) {
      byName = new Map();
      for (const e of this.ofType(type)) push(byName, `${e.instance}\u0000${e.name}`, e);
      this.named.set(type, byName);
    }
    return byName.get(`${instance}\u0000${name}`) ?? [];
  }

  /** The first object of a type with this name on an instance, if any. */
  findOne(instance: string, type: string, name: string): Entity | undefined {
    return this.find(instance, type, name)[0];
  }

  /** Every object of a type (built once, on first use). */
  ofType(type: string): Entity[] {
    if (!this.typed) {
      this.typed = new Map();
      for (const e of this.bundle.entities) push(this.typed, e.type, e);
    }
    return this.typed.get(type) ?? [];
  }

  /** The object types in the catalog. */
  entityTypes(): string[] {
    this.ofType("");
    return [...this.typed!.keys()];
  }

  countBy<K extends "type" | "product">(key: K): Map<K extends "type" ? EntityType : Product, number> {
    const counts = new Map();
    // By type: the type index has them (in the same order, first seen first).
    if (key === "type") {
      for (const t of this.entityTypes()) counts.set(t, this.typed!.get(t)!.length);
      return counts;
    }
    for (const e of this.bundle.entities) counts.set(e[key], (counts.get(e[key]) ?? 0) + 1);
    return counts;
  }
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

/**
 * The `?bundle=` override, when it is safe to follow: a path on this same site (an absolute
 * URL to the same origin is allowed too). Anything else (another site, a data: or
 * javascript: URL) is ignored, so a crafted link cannot show someone else's catalog here.
 */
export function bundleOverride(location: Pick<Location, "search" | "href" | "origin"> = window.location): { url?: string; refused?: string } {
  const raw = new URLSearchParams(location.search).get("bundle");
  if (!raw) return {};
  try {
    const u = new URL(raw, location.href);
    if ((u.protocol === "http:" || u.protocol === "https:") && u.origin === location.origin) return { url: raw };
  } catch { /* not a URL */ }
  return { refused: raw };
}

/** Where the default bundle lives: a same-site `?bundle=` overrides `./catalog/catalog.json`. */
export function defaultBundleUrl(location: Pick<Location, "search" | "href" | "origin"> = window.location): string {
  return bundleOverride(location).url ?? `${import.meta.env.BASE_URL}catalog/catalog.json`;
}

type Shard = NonNullable<CatalogBundle["shards"]>[number];

async function sha256Here(data: ArrayBuffer): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null; // not available outside secure contexts
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

let hasher: Worker | null | undefined;
let hashes = 0;
const waiting = new Map<number, (r: { hex?: string; error?: string }) => void>();

/** SHA-256 of a shard, worked out in a worker where there is one (the digest blocks the
 * thread that asks for it: about half a second for a catalog of 500,000 objects). The worker
 * gets a copy; the page goes on reading the shard meanwhile. */
async function sha256Hex(data: ArrayBuffer): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null; // not available outside secure contexts
  if (hasher === undefined) {
    try {
      hasher = typeof Worker === "undefined" ? null : new Worker(new URL("./hashWorker.ts", import.meta.url), { type: "module" });
      hasher?.addEventListener("message", (ev: MessageEvent<{ id: number; hex?: string; error?: string }>) => {
        waiting.get(ev.data.id)?.(ev.data);
        waiting.delete(ev.data.id);
      });
      hasher?.addEventListener("error", () => {
        // No worker after all (blocked by the page's policy): digest here from now on.
        hasher = null;
        for (const done of waiting.values()) done({ error: "worker" });
        waiting.clear();
      });
    } catch {
      hasher = null;
    }
  }
  const worker = hasher;
  if (!worker) return sha256Here(data);
  const copy = data.slice(0);
  const id = ++hashes;
  const r = await new Promise<{ hex?: string; error?: string }>((resolve) => {
    waiting.set(id, resolve);
    worker.postMessage({ id, data: copy }, [copy]);
  });
  return r.hex ?? sha256Here(data);
}

/** Shards read at once: enough to keep the network busy, few enough that a catalog of
 * hundreds of shards does not hold them all in memory (and in flight) together. Six is the
 * browsers' connection limit per host over HTTP/1.1: with three, a hundred small shards
 * waited on each other's round trips. */
export const SHARD_CONCURRENCY = 6;

/** Inline a manifest's shards. `read` returns a shard's bytes given its relative path. They
 * are read a few at a time, and no more once ``signal`` is aborted. */
export async function inlineShards(
  manifest: CatalogBundle,
  read: (shard: Shard) => Promise<ArrayBuffer>,
  signal?: AbortSignal,
): Promise<CatalogBundle> {
  if (!manifest.shards?.length) return manifest;
  const entities = [...manifest.entities];
  // Relationships go into one store as each file is read: its numbers are kept, not its
  // rows (millions of numbers as a JavaScript array) or one object per relationship.
  const builder = new EdgeStoreBuilder();
  const first = builder.chunkOfEdges(manifest.edges);
  const parts = await mapLimited(manifest.shards, SHARD_CONCURRENCY, async (shard) => {
    const data = await read(shard);
    throwIfAborted(signal);
    // The digest runs off the page's thread: check it while the shard is read, before using it.
    const hashing = sha256Hex(data);
    const parsing = parseJsonBytesAsync(new Uint8Array(data), undefined, signal);
    const [hash, parsed] = await Promise.allSettled([hashing, parsing]);
    if (hash.status === "rejected") throw hash.reason;
    const digest = hash.value;
    if (digest && digest !== shard.sha256) throw new BundleError(`Shard ${shard.path} is corrupt (sha256 mismatch).`);
    if (parsed.status === "rejected") throw parsed.reason;
    const body = parsed.value as Record<string, unknown>;
    if (shard.kind === "edges") {
      if (body.edgeTable) {
        const steps = builder.tableSteps(body.edgeTable as EdgeTable);
        for (;;) {
          let r: IteratorResult<void, EdgeChunk>;
          try {
            r = steps.next();
          } catch {
            throw new BundleError("The catalog's relationships are damaged (edgeTable).");
          }
          if (r.done) return { shard, chunk: r.value };
          await new Promise((resolve) => setTimeout(resolve, 0));
          throwIfAborted(signal);
        }
      }
      if (Array.isArray(body.edges)) return { shard, chunk: builder.chunkOfEdges(body.edges as Edge[]) };
    }
    return { shard, body, chunk: undefined };
  }, signal);
  const chunks: EdgeChunk[] = [first];
  for (const part of parts) {
    if (part.chunk) {
      chunks.push(part.chunk);
      continue;
    }
    const { shard, body } = part as { shard: Shard; body: Record<string, unknown> };
    const items = body[shard.kind];
    if (!Array.isArray(items)) throw new BundleError(`Shard ${shard.path} has no ${shard.kind} array.`);
    if (shard.kind !== "entities") throw new BundleError(`Shard ${shard.path} has no ${shard.kind} array.`);
    // A loop, not push(...items): spreading hundreds of thousands of items into one call
    // overflows the browser's stack ("Maximum call stack size exceeded").
    for (const item of items) entities.push(item);
  }
  const out = {} as CatalogBundle;
  for (const k of Object.keys(manifest) as (keyof CatalogBundle)[]) if (k !== "shards" && k !== "edges") (out as unknown as Record<string, unknown>)[k] = manifest[k];
  out.entities = entities;
  return attachEdges(out, builder.finish(chunks));
}

/** Download a catalog (and its shards). Aborting ``signal`` (a newer load) stops the
 * downloads and the reading. */
export async function fetchBundle(url: string, onStage?: (stage: string) => void, signal?: AbortSignal): Promise<CatalogBundle> {
  onStage?.("Downloading the catalog…");
  const resp = await fetch(url, { cache: "no-cache", signal });
  if (!resp.ok) throw new BundleError(`Could not load ${url} (HTTP ${resp.status}).`);
  const bytes = new Uint8Array(await resp.arrayBuffer());
  onStage?.("Reading the catalog…");
  const manifest = await parseBundleBytesAsync(bytes, signal);
  if (manifest.shards?.length) onStage?.(`Downloading and reading ${manifest.shards.length} catalog files…`);
  const base = new URL(url, window.location.href);
  const bundle = await inlineShards(manifest, async (shard) => {
    const r = await fetch(new URL(shard.path, base), { cache: "no-cache", signal });
    if (!r.ok) throw new BundleError(`Could not load shard ${shard.path} (HTTP ${r.status}).`);
    return r.arrayBuffer();
  }, signal);
  // A manifest lists its shards' sha256 (checked as they are read): its fingerprint covers them.
  return withContentKey(bundle, fingerprint(bytes));
}

/**
 * Open a bundle from local files (never uploaded). Accepts a single-file bundle, or a
 * sharded bundle selected as a folder / several files (matched by relative path or name).
 */
export async function openLocalFiles(
  files: File[],
  onStage?: (stage: string) => void,
  signal?: AbortSignal,
): Promise<{ bundle: CatalogBundle; label: string }> {
  if (!files.length) throw new BundleError("No file selected.");
  const pathOf = (f: File) => (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
  const manifestFile =
    files.find((f) => /(^|\/)catalog\.json$/.test(pathOf(f)) && !/\/entities\//.test(pathOf(f))) ??
    (files.length === 1 ? files[0] : undefined);
  if (!manifestFile) throw new BundleError("Select catalog.json (and its shard files), or the bundle folder.");
  onStage?.(`Reading ${manifestFile.name}…`);
  const bytes = new Uint8Array(await manifestFile.arrayBuffer());
  throwIfAborted(signal);
  const manifest = await parseBundleBytesAsync(bytes, signal);
  if (manifest.shards?.length) onStage?.(`Reading ${manifest.shards.length} catalog files…`);
  const root = pathOf(manifestFile).replace(/catalog\.json$/, "");
  const bundle = await inlineShards(manifest, async (shard) => {
    const exact = files.find((f) => pathOf(f) === root + shard.path);
    const byName = files.filter((f) => f.name === shard.path.split("/").pop());
    const file = exact ?? (byName.length === 1 ? byName[0] : undefined);
    if (!file) throw new BundleError(`Missing shard file ${shard.path}. Open the whole bundle folder.`);
    return file.arrayBuffer();
  }, signal);
  return { bundle: withContentKey(bundle, fingerprint(bytes)), label: `local ${manifest.shards?.length ? "folder" : "file"}: ${pathOf(manifestFile)}` };
}
