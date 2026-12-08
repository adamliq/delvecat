import type { CatalogBundle, Edge } from "../generated/catalog";

/**
 * A catalog's relationships held as numbers: each id once, and per relationship its two
 * ends, type and origin in typed arrays (10 bytes each). As one object each they took
 * about 40 bytes plus their own copies of the id strings: 120 MB at 3 million, which
 * every garbage collection had to walk. An Edge object is made when one is asked for.
 */

/** Relationships as catalog files store them (schema 0.2): ids once, four numbers per edge. */
export interface EdgeTable {
  ids: string[];
  types: Edge["type"][];
  origins: string[];
  rows: number[];
}

export class EdgeStore {
  constructor(
    /** The ends, by number. */
    readonly ids: string[],
    readonly from: Int32Array,
    readonly to: Int32Array,
    /** Each relationship's type, as its position in ``typeNames``. */
    readonly typeOf: Uint8Array | Uint16Array,
    readonly typeNames: Edge["type"][],
    /** Each relationship's origin, as its position in ``originNames`` (-1: none). */
    readonly originOf: Int16Array,
    readonly originNames: string[],
  ) {}

  get length(): number {
    return this.from.length;
  }

  /** Relationship ``i`` as an object (a new one each time). */
  edge(i: number): Edge {
    const e: Edge = { from: this.ids[this.from[i]], to: this.ids[this.to[i]], type: this.typeNames[this.typeOf[i]] };
    const o = this.originOf[i];
    if (o >= 0) e.origin = this.originNames[o] as Edge["origin"];
    return e;
  }

  /** Every relationship as objects, in order. */
  toArray(start = 0, end = this.length): Edge[] {
    const out: Edge[] = new Array(Math.max(0, end - start));
    for (let i = start; i < end; i++) out[i - start] = this.edge(i);
    return out;
  }

  /** The relationships for which ``keep`` (given a relationship's number) is true. */
  filter(keep: (i: number) => boolean): EdgeStore {
    const at: number[] = [];
    for (let i = 0; i < this.length; i++) if (keep(i)) at.push(i);
    const pick = <A extends Int32Array | Uint8Array | Uint16Array | Int16Array>(a: A): A => {
      const out = new (a.constructor as new (n: number) => A)(at.length);
      for (let j = 0; j < at.length; j++) out[j] = a[at[j]];
      return out;
    };
    return new EdgeStore(this.ids, pick(this.from), pick(this.to), pick(this.typeOf), this.typeNames, pick(this.originOf), this.originNames);
  }

  /** These relationships followed by ``more``. */
  concat(more: readonly Edge[]): EdgeStore {
    if (!more.length) return this;
    const b = new EdgeStoreBuilder(this);
    return b.finish([b.chunkOfStore(this), b.chunkOfEdges(more)]);
  }

  /** The compact stored form (what Export writes). */
  toTable(): EdgeTable {
    const rows: number[] = new Array(this.length * 4);
    for (let i = 0; i < this.length; i++) {
      rows[i * 4] = this.from[i];
      rows[i * 4 + 1] = this.to[i];
      rows[i * 4 + 2] = this.typeOf[i];
      rows[i * 4 + 3] = this.originOf[i];
    }
    return { ids: this.ids.slice(), types: this.typeNames.slice(), origins: this.originNames.slice(), rows };
  }

  static fromEdges(edges: readonly Edge[]): EdgeStore {
    const b = new EdgeStoreBuilder();
    return b.finish([b.chunkOfEdges(edges)]);
  }

  static fromTable(t: EdgeTable): EdgeStore {
    const b = new EdgeStoreBuilder();
    return b.finish([b.chunkOfTable(t)]);
  }
}

/** Work between pauses in EdgeStoreBuilder.tableSteps (ids; four times as many rows). */
const TABLE_STEP = 100_000;

/** Part of a store being built (one catalog file's relationships). */
export interface EdgeChunk {
  from: Int32Array;
  to: Int32Array;
  typeOf: Uint16Array;
  originOf: Int16Array;
}

/** Builds a store from parts numbered against one another: each id, type and origin gets
 * its number once, however many parts mention it. Parts are put together in the order
 * given to finish(). */
export class EdgeStoreBuilder {
  private readonly ids: string[] = [];
  private readonly num = new Map<string, number>();
  private readonly types: Edge["type"][] = [];
  private readonly typeNum = new Map<string, number>();
  private readonly origins: string[] = [];
  private readonly originNum = new Map<string, number>();

  /** Start from an existing store's numbering (its parts can then be added as they are). */
  constructor(base?: EdgeStore) {
    if (!base) return;
    base.ids.forEach((id, i) => { this.ids.push(id); this.num.set(id, i); });
    base.typeNames.forEach((t, i) => { this.types.push(t); this.typeNum.set(t, i); });
    base.originNames.forEach((o, i) => { this.origins.push(o); this.originNum.set(o, i); });
  }

  private id(s: string): number {
    let i = this.num.get(s);
    if (i === undefined) {
      this.num.set(s, (i = this.ids.length));
      this.ids.push(s);
    }
    return i;
  }

  private type(t: Edge["type"]): number {
    let i = this.typeNum.get(t);
    if (i === undefined) {
      this.typeNum.set(t, (i = this.types.length));
      this.types.push(t);
    }
    return i;
  }

  private origin(o: string | undefined): number {
    if (o === undefined || o === null) return -1;
    let i = this.originNum.get(o);
    if (i === undefined) {
      this.originNum.set(o, (i = this.origins.length));
      this.origins.push(o);
    }
    return i;
  }

  /** A stored table's relationships: its ids are numbered once each, not per relationship. */
  chunkOfTable(t: EdgeTable): EdgeChunk {
    const steps = this.tableSteps(t);
    for (;;) {
      const r = steps.next();
      if (r.done) return r.value;
    }
  }

  /** chunkOfTable, yielding every TABLE_STEP ids or relationships (3 million took 250 ms). */
  *tableSteps(t: EdgeTable): Generator<void, EdgeChunk> {
    const rows = t.rows;
    if (rows.length % 4) throw new Error("The catalog's relationships are damaged (edgeTable).");
    const n = rows.length / 4;
    const ids = new Int32Array(t.ids.length);
    for (let i = 0; i < t.ids.length; i++) {
      ids[i] = this.id(t.ids[i]);
      if (i % TABLE_STEP === TABLE_STEP - 1) yield;
    }
    const types = Uint16Array.from(t.types, (s) => this.type(s));
    const origins = Int16Array.from(t.origins, (s) => this.origin(s));
    const c: EdgeChunk = { from: new Int32Array(n), to: new Int32Array(n), typeOf: new Uint16Array(n), originOf: new Int16Array(n) };
    for (let i = 0, r = 0; i < n; i++, r += 4) {
      if (i % (TABLE_STEP * 4) === TABLE_STEP * 4 - 1) yield;
      const f = ids[rows[r]], to = ids[rows[r + 1]], ty = types[rows[r + 2]];
      if (f === undefined || to === undefined || ty === undefined) throw new Error("The catalog's relationships are damaged (edgeTable).");
      c.from[i] = f;
      c.to[i] = to;
      c.typeOf[i] = ty;
      const o = rows[r + 3];
      c.originOf[i] = o >= 0 ? origins[o] : -1;
    }
    return c;
  }

  chunkOfEdges(edges: readonly Edge[]): EdgeChunk {
    const n = edges.length;
    const c: EdgeChunk = { from: new Int32Array(n), to: new Int32Array(n), typeOf: new Uint16Array(n), originOf: new Int16Array(n) };
    for (let i = 0; i < n; i++) {
      const e = edges[i];
      c.from[i] = this.id(e.from);
      c.to[i] = this.id(e.to);
      c.typeOf[i] = this.type(e.type);
      c.originOf[i] = this.origin(e.origin);
    }
    return c;
  }

  /** A store built on the same numbering (constructor ``base``), as a part. */
  chunkOfStore(s: EdgeStore): EdgeChunk {
    return { from: s.from, to: s.to, typeOf: Uint16Array.from(s.typeOf), originOf: s.originOf };
  }

  finish(chunks: readonly EdgeChunk[]): EdgeStore {
    let n = 0;
    for (const c of chunks) n += c.from.length;
    const from = new Int32Array(n), to = new Int32Array(n), originOf = new Int16Array(n);
    const typeOf = this.types.length > 256 ? new Uint16Array(n) : new Uint8Array(n);
    let at = 0;
    for (const c of chunks) {
      from.set(c.from, at);
      to.set(c.to, at);
      typeOf.set(c.typeOf, at);
      originOf.set(c.originOf, at);
      at += c.from.length;
    }
    return new EdgeStore(this.ids, from, to, typeOf, this.types, originOf, this.origins);
  }
}

// --- a bundle's relationships ---------------------------------------------------------

const stores = new WeakMap<object, EdgeStore>();
/** Stores made from plain arrays, per array (the same catalog opened again shares one). */
const fromArrays = new WeakMap<readonly Edge[], EdgeStore>();

/**
 * Give a bundle these relationships: ``bundle.edges`` becomes an array made from the store
 * the first time it is read (export, editing, tests), and code that knows the store reads
 * it without making one. Setting ``edges`` replaces them with that array.
 */
export function attachEdges<T extends CatalogBundle>(bundle: T, store: EdgeStore): T {
  stores.set(bundle, store);
  let made: Edge[] | undefined;
  Object.defineProperty(bundle, "edges", {
    configurable: true,
    enumerable: true,
    get: () => (made ??= store.toArray()),
    set: (v: Edge[]) => {
      stores.delete(bundle);
      Object.defineProperty(bundle, "edges", { value: v, writable: true, enumerable: true, configurable: true });
    },
  });
  return bundle;
}

/** A bundle's relationships as a store (made from ``bundle.edges`` if it has none). */
export function edgeStoreOf(bundle: { edges?: readonly Edge[] }): EdgeStore {
  const s = stores.get(bundle);
  if (s) return s;
  const edges = bundle.edges ?? [];
  let made = fromArrays.get(edges);
  if (!made || made.length !== edges.length) fromArrays.set(edges, (made = EdgeStore.fromEdges(edges)));
  return made;
}

/** How many relationships a bundle has, without making its array. */
export const edgeCount = (bundle: { edges?: readonly Edge[] }): number => stores.get(bundle)?.length ?? bundle.edges?.length ?? 0;

/**
 * A copy of ``bundle`` with ``changes``: like ``{ ...bundle, ...changes }``, but keeping
 * its relationships as a store (spreading would make the array) unless ``changes`` has
 * ``edges`` or ``store`` is given.
 */
export function rebundle<T extends CatalogBundle>(bundle: T, changes: Partial<T>, store?: EdgeStore): T {
  const out = {} as T;
  for (const k of Object.keys(bundle) as (keyof T)[]) if (k !== "edges") out[k] = bundle[k];
  Object.assign(out, changes);
  if (!("edges" in changes)) attachEdges(out, store ?? edgeStoreOf(bundle));
  return out;
}
