/**
 * Whole-catalog questions about how objects depend on each other, of the kind a graph
 * database answers (Apache HugeGraph's traversers and graph algorithms were the model):
 * loops, what the most depends on, groups cut off from the rest, near-duplicate searches,
 * what two objects have in common, and chains of a given shape.
 *
 * The dependency graph is the lineage one (data flows from an index to the search reading
 * it, from a macro to the search using it), without drilldowns, which are navigation. All
 * of it works on object numbers in typed arrays and yields now and then (run it with
 * useSliced or finish), so it stays usable at millions of relationships.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { flowDirection } from "./lineage";
import { sortSteps } from "./sliced";

/** Work between pauses. */
const STEP = 200_000;

/** Objects with more links than this are "busy" (an index every search reads, an app with
 * thousands of objects): walks note them but do not go on through them, unless asked to. */
export const BUSY_LINKS = 2000;

interface Run<T> { work: Generator<void, T>; done: boolean; value?: T; failed?: { error: unknown } }
const runs = new WeakMap<Catalog, Map<string, Run<unknown>>>();

/** One run of a piece of work per catalog, shared by every page asking for it: leaving a page
 * before the work is done does not throw it away, and the next page goes on from there. */
function* shared<T>(catalog: Catalog, key: string, make: () => Generator<void, T>): Generator<void, T> {
  let m = runs.get(catalog);
  if (!m) runs.set(catalog, (m = new Map()));
  let r = m.get(key) as Run<T> | undefined;
  if (!r) m.set(key, (r = { work: make(), done: false }));
  while (!r.done) {
    let s: IteratorResult<void, T>;
    try {
      s = r.work.next();
    } catch (e) {
      // Every page waiting on this run gets the error, and the next asking starts afresh.
      r.failed = { error: e };
      r.done = true;
      if (m.get(key) === r) m.delete(key);
      throw e;
    }
    if (s.done) { r.done = true; r.value = s.value; } else yield;
  }
  if (r.failed) throw r.failed.error;
  return r.value as T;
}

export interface DepGraph {
  /** Object numbers run 0..n-1 (catalog.numberOf). */
  n: number;
  /** What each object feeds: down[downStart[u] .. downStart[u + 1]). */
  downStart: Int32Array;
  down: Int32Array;
  /** What each object depends on: up[upStart[w] .. upStart[w + 1]). */
  upStart: Int32Array;
  up: Int32Array;
}

/** A drilldown is a way to move between dashboards, not a dependency. */
const NOT_DEPENDENCY = new Set<string>(["drillsInto"]);

/** The catalog's dependency graph, both ways, each pair once. */
export function dependencyGraph(catalog: Catalog): Generator<void, DepGraph> {
  return shared(catalog, "graph", () => buildGraph(catalog));
}

function* buildGraph(catalog: Catalog): Generator<void, DepGraph> {
  const { from, to, typeOf, typeNames, ids, length } = catalog.edges;
  const dir = Int8Array.from(typeNames, (t) => (NOT_DEPENDENCY.has(t) ? 0 : flowDirection(t)));
  const n = ids.length;
  // Downstream lists first, with repeats (a search that reads and uses one lookup)...
  const cnt = new Int32Array(n + 1);
  let m = 0;
  for (let p = 0; p < length; p++) {
    if (p % STEP === STEP - 1) yield;
    const d = dir[typeOf[p]];
    if (!d || from[p] === to[p]) continue;
    cnt[(d > 0 ? from[p] : to[p]) + 1]++;
    m++;
  }
  for (let i = 0; i < n; i++) cnt[i + 1] += cnt[i];
  const raw = new Int32Array(m), k = cnt.slice(0, n);
  for (let p = 0; p < length; p++) {
    if (p % STEP === STEP - 1) yield;
    const d = dir[typeOf[p]];
    if (!d || from[p] === to[p]) continue;
    const u = d > 0 ? from[p] : to[p];
    raw[k[u]++] = d > 0 ? to[p] : from[p];
  }
  // ...then each object's list once per neighbour (a stamp per object, no set of pairs).
  const stamp = new Int32Array(n);
  const downStart = new Int32Array(n + 1), upStart = new Int32Array(n + 1);
  let kept = 0, work = 0;
  for (let u = 0; u < n; u++) {
    for (let j = cnt[u]; j < cnt[u + 1]; j++) {
      if (++work % STEP === 0) yield;
      const w = raw[j];
      if (stamp[w] === u + 1) continue;
      stamp[w] = u + 1;
      raw[kept++] = w;
      upStart[w + 1]++;
    }
    downStart[u + 1] = kept;
  }
  const down = raw.slice(0, kept);
  for (let i = 0; i < n; i++) upStart[i + 1] += upStart[i];
  const up = new Int32Array(kept), uk = upStart.slice(0, n);
  for (let u = 0; u < n; u++) {
    for (let j = downStart[u]; j < downStart[u + 1]; j++) {
      up[uk[down[j]]++] = u;
      if (++work % STEP === 0) yield;
    }
  }
  return { n, downStart, down, upStart, up };
}

/** Links of an object in the dependency graph, both ways. */
const degree = (g: DepGraph, u: number) => g.downStart[u + 1] - g.downStart[u] + g.upStart[u + 1] - g.upStart[u];

/** Groups of objects that all reach each other along the links (Tarjan's algorithm, without
 * recursion): each group of two or more is a loop. */
export function* stronglyConnected(n: number, start: Int32Array, adj: Int32Array): Generator<void, number[][]> {
  const index = new Int32Array(n).fill(-1), low = new Int32Array(n);
  const onStack = new Uint8Array(n);
  const stack = new Int32Array(n);
  const callV = new Int32Array(n), callE = new Int32Array(n);
  let sp = 0, cp = 0, next = 0, work = 0;
  const out: number[][] = [];
  for (let s = 0; s < n; s++) {
    if (index[s] >= 0 || start[s] === start[s + 1]) continue;
    index[s] = low[s] = next++;
    stack[sp++] = s;
    onStack[s] = 1;
    callV[cp] = s;
    callE[cp] = start[s];
    cp++;
    while (cp > 0) {
      if (++work % STEP === 0) yield;
      const v = callV[cp - 1], e = callE[cp - 1];
      if (e < start[v + 1]) {
        callE[cp - 1] = e + 1;
        const w = adj[e];
        if (index[w] < 0) {
          index[w] = low[w] = next++;
          stack[sp++] = w;
          onStack[w] = 1;
          callV[cp] = w;
          callE[cp] = start[w];
          cp++;
        } else if (onStack[w] && index[w] < low[v]) low[v] = index[w];
      } else {
        cp--;
        if (cp > 0) {
          const u = callV[cp - 1];
          if (low[v] < low[u]) low[u] = low[v];
        }
        if (low[v] === index[v]) {
          const comp: number[] = [];
          let w: number;
          do {
            w = stack[--sp];
            onStack[w] = 0;
            comp.push(w);
          } while (w !== v);
          if (comp.length > 1) out.push(comp);
        }
      }
    }
  }
  return out;
}

// --- 1. Loops ------------------------------------------------------------------------------

export type LoopKind = "definitions" | "roles" | "feedback" | "sharedStore" | "selfUpdating" | "other";

export const LOOP_KIND: Record<LoopKind, { label: string; tone: "critical" | "warning" | "info"; about: string }> = {
  definitions: {
    label: "Definitions that call each other", tone: "critical",
    about: "Macros, event types or field definitions that refer to each other in a circle: Splunk cannot expand them, so every search using one fails or gets nothing.",
  },
  roles: {
    label: "Roles that inherit from each other", tone: "critical",
    about: "Roles that import each other in a circle: what each can do is hard to tell, and Splunk may refuse the change that closes the circle on another stack.",
  },
  feedback: {
    label: "Searches fed by their own results", tone: "warning",
    about: "Several searches whose results come back to them through lookups, summary indexes or collections: one wrong result keeps feeding itself.",
  },
  sharedStore: {
    label: "Searches sharing a store they write", tone: "info",
    about: "Several searches that read and write one index, lookup or collection (the notable or risk index, a summary index): usual in Enterprise Security, worth a look only if one search's results should not reach the others.",
  },
  selfUpdating: {
    label: "Searches that read what they write", tone: "info",
    about: "One search and the lookups, summary indexes or collections it both reads and writes: usually a tracker kept up to date on purpose.",
  },
  other: { label: "Other loops", tone: "warning", about: "Objects that depend on each other in a circle." },
};

const DEFINITION = new Set(["macro", "eventtype", "tag", "fieldAlias", "calculatedField", "fieldExtraction", "transform", "automaticLookup"]);
const SEARCHING = new Set(["savedSearch", "correlationSearch", "adhocSearch", "dashboard", "scheduledView", "riskRule"]);

export interface Loop {
  kind: LoopKind;
  /** In the order the loop runs, where it could be followed; the first few hundred. */
  members: Entity[];
  size: number;
  /** Every member's id, when there are more than ``members`` holds. */
  allIds?: Set<string>;
}

const STORE = new Set(["index", "lookup", "kvCollection"]);

function loopKind(members: Entity[]): LoopKind {
  if (members.every((e) => DEFINITION.has(e.type))) return "definitions";
  if (members.every((e) => e.type === "role")) return "roles";
  const searches = members.filter((e) => SEARCHING.has(e.type)).length;
  if (searches === 1) return "selfUpdating";
  // Several searches round one store (each reading and writing the notable index): one store, the rest searches.
  const rest = members.filter((e) => !SEARCHING.has(e.type));
  if (searches > 1 && rest.length === 1 && STORE.has(rest[0].type)) return "sharedStore";
  if (searches > 1) return "feedback";
  return "other";
}

/** The loop's members in the order it runs (each feeds the next), starting from its first in
 * name order: walked along the links within the group. Falls back to name order. */
function loopOrder(members: number[], start: Int32Array, adj: Int32Array, catalog: Catalog): number[] {
  const inGroup = new Set(members);
  const name = (u: number) => catalog.entityOfNumber(u)?.name ?? "";
  const first = [...members].sort((a, b) => name(a).localeCompare(name(b)))[0];
  const order = [first], used = new Set([first]);
  let at = first;
  while (order.length < members.length) {
    let nextU = -1;
    for (let j = start[at]; j < start[at + 1]; j++) if (inGroup.has(adj[j]) && !used.has(adj[j])) { nextU = adj[j]; break; }
    if (nextU < 0) break;
    order.push(nextU);
    used.add(nextU);
    at = nextU;
  }
  if (order.length < members.length) for (const u of [...members].sort((a, b) => name(a).localeCompare(name(b)))) if (!used.has(u)) order.push(u);
  return order;
}

/** Relationship type's links among objects, as a graph by number (role inheritance). */
function linksOfType(catalog: Catalog, type: string): { start: Int32Array; adj: Int32Array; self: number[] } {
  const { from, to, typeOf, typeNames, ids, length } = catalog.edges;
  const t = typeNames.indexOf(type as never);
  const n = ids.length;
  const start = new Int32Array(n + 1);
  const self: number[] = [];
  if (t < 0) return { start, adj: new Int32Array(0), self };
  let m = 0;
  for (let p = 0; p < length; p++) {
    if (typeOf[p] !== t) continue;
    if (from[p] === to[p]) { self.push(from[p]); continue; }
    start[from[p] + 1]++;
    m++;
  }
  for (let i = 0; i < n; i++) start[i + 1] += start[i];
  const adj = new Int32Array(m), k = start.slice(0, n);
  for (let p = 0; p < length; p++) if (typeOf[p] === t && from[p] !== to[p]) adj[k[from[p]]++] = to[p];
  return { start, adj, self };
}

const LOOP_ORDER: LoopKind[] = ["definitions", "roles", "feedback", "other", "sharedStore", "selfUpdating"];
const MAX_MEMBERS = 300;

/** Every loop in the catalog: in the dependency graph, in role inheritance, and objects that
 * use themselves (a macro calling itself). Most serious first, then largest. */
export function findLoops(catalog: Catalog): Generator<void, Loop[]> {
  return shared(catalog, "loops", () => buildLoops(catalog));
}

function* buildLoops(catalog: Catalog): Generator<void, Loop[]> {
  const g = yield* dependencyGraph(catalog);
  const loops: Loop[] = [];
  const make = (nums: number[], start: Int32Array, adj: Int32Array, kind?: LoopKind) => {
    const big = nums.length > MAX_MEMBERS;
    const ordered = big ? nums.slice(0, MAX_MEMBERS) : loopOrder(nums, start, adj, catalog);
    const members = ordered.flatMap((u) => { const e = catalog.entityOfNumber(u); return e ? [e] : []; });
    const all = big ? nums.flatMap((u) => { const e = catalog.entityOfNumber(u); return e ? [e] : []; }) : members;
    if (members.length) {
      loops.push({ kind: kind ?? loopKind(all), members, size: nums.length, ...(big ? { allIds: new Set(all.map((e) => e.id)) } : {}) });
    }
  };
  for (const c of yield* stronglyConnected(g.n, g.downStart, g.down)) make(c, g.downStart, g.down);
  const roles = linksOfType(catalog, "inherits");
  for (const c of yield* stronglyConnected(g.n, roles.start, roles.adj)) make(c, roles.start, roles.adj, "roles");
  // An object that depends on itself: the dependency graph leaves such links out.
  const { from, to, typeOf, typeNames, length } = catalog.edges;
  const selfSeen = new Set<number>();
  for (let p = 0; p < length; p++) {
    if (p % STEP === STEP - 1) yield;
    if (from[p] !== to[p] || selfSeen.has(from[p])) continue;
    const type = typeNames[typeOf[p]];
    if (type !== "inherits" && (NOT_DEPENDENCY.has(type) || !flowDirection(type))) continue;
    selfSeen.add(from[p]);
    const e = catalog.entityOfNumber(from[p]);
    if (e) loops.push({ kind: type === "inherits" ? "roles" : DEFINITION.has(e.type) ? "definitions" : SEARCHING.has(e.type) ? "selfUpdating" : "other", members: [e], size: 1 });
  }
  loops.sort((a, b) => LOOP_ORDER.indexOf(a.kind) - LOOP_ORDER.indexOf(b.kind) || b.size - a.size || a.members[0].name.localeCompare(b.members[0].name));
  return loops;
}

/** The loops an object is in (its page's note). */
export function loopsOf(loops: Loop[], id: string): Loop[] {
  return loops.filter((l) => l.allIds?.has(id) ?? l.members.some((e) => e.id === id));
}

// --- 5. What the most depends on ----------------------------------------------------------

export interface Reliance {
  /** PageRank over the dependency links, reversed: an object depended on by objects that are
   * themselves depended on ranks high. Sums to 1. */
  rank: Float64Array;
  /** Betweenness estimated from ``samples`` starting objects: how often an object is on the
   * shortest way from one object to another along the links (a single point of passage). */
  between: Float64Array;
  samples: number;
  /** Every object was a start: exact, not estimated. */
  exact: boolean;
  graph: DepGraph;
  /** Objects that may be ranked (they feed something), highest rank first. */
  byRank: Int32Array;
  /** Their types, with how many of each, most first. */
  types: [string, number][];
}


/** Starting objects for betweenness: every one in a small catalog, fewer as it grows (about
 * 40 million steps in all), never fewer than 32. */
const sampleCount = (starts: number, size: number) => Math.min(starts, Math.max(32, Math.floor(40_000_000 / Math.max(1, size))));

export function reliance(catalog: Catalog, samples?: number, iterations = 30, damping = 0.85): Generator<void, Reliance> {
  const usual = samples === undefined && iterations === 30 && damping === 0.85;
  return usual ? shared(catalog, "reliance", () => buildReliance(catalog)) : buildReliance(catalog, samples, iterations, damping);
}

function* buildReliance(catalog: Catalog, samples?: number, iterations = 30, damping = 0.85): Generator<void, Reliance> {
  const g = yield* dependencyGraph(catalog);
  const { n, upStart, up, downStart, down } = g;
  let rank = new Float64Array(n).fill(n ? 1 / n : 0);
  let next = new Float64Array(n);
  for (let it = 0; it < iterations; it++) {
    let dangling = 0;
    for (let w = 0; w < n; w++) if (upStart[w] === upStart[w + 1]) dangling += rank[w];
    next.fill((1 - damping) / n + (damping * dangling) / n);
    for (let w = 0; w < n; w++) {
      const deg = upStart[w + 1] - upStart[w];
      if (!deg) continue;
      const share = (damping * rank[w]) / deg;
      for (let j = upStart[w]; j < upStart[w + 1]; j++) next[up[j]] += share;
    }
    [rank, next] = [next, rank];
    yield;
  }
  // Brandes' betweenness from a spread of starting objects (those that feed something).
  const between = new Float64Array(n);
  const starts: number[] = [];
  for (let u = 0; u < n; u++) if (downStart[u] !== downStart[u + 1]) starts.push(u);
  const want = samples ?? sampleCount(starts.length, n + down.length);
  const stride = Math.max(1, Math.floor(starts.length / want));
  const chosen = starts.filter((_, i) => i % stride === 0).slice(0, want);
  const dist = new Int32Array(n).fill(-1), sigma = new Float64Array(n), delta = new Float64Array(n);
  const order = new Int32Array(n);
  let work = 0;
  for (const s of chosen) {
    let head = 0, tail = 0;
    order[tail++] = s;
    dist[s] = 0;
    sigma[s] = 1;
    while (head < tail) {
      const v = order[head++];
      for (let j = downStart[v]; j < downStart[v + 1]; j++) {
        const w = down[j];
        if (dist[w] < 0) { dist[w] = dist[v] + 1; order[tail++] = w; }
        if (dist[w] === dist[v] + 1) sigma[w] += sigma[v];
      }
      if (++work % STEP === 0) yield;
    }
    for (let i = tail - 1; i > 0; i--) {
      const w = order[i];
      for (let j = upStart[w]; j < upStart[w + 1]; j++) {
        const v = up[j];
        if (dist[v] === dist[w] - 1) delta[v] += (sigma[v] / sigma[w]) * (1 + delta[w]);
      }
      if (++work % STEP === 0) yield;
      between[w] += delta[w];
    }
    for (let i = 0; i < tail; i++) { const u = order[i]; dist[u] = -1; sigma[u] = 0; delta[u] = 0; }
    yield;
  }
  // Objects that may be ranked, highest first, and how many of each type: worked out once
  // here, so choosing a type on the page is quick.
  const ranked: number[] = [];
  const types = new Map<string, number>();
  for (let u = 0; u < n; u++) {
    if (downStart[u] === downStart[u + 1]) continue;
    const e = catalog.entityOfNumber(u);
    if (!e || NOT_RANKED.has(e.type)) continue;
    ranked.push(u);
    types.set(e.type, (types.get(e.type) ?? 0) + 1);
    if (u % STEP === STEP - 1) yield;
  }
  const byRank = yield* sortSteps(ranked, (a, b) => rank[b] - rank[a]);
  return {
    rank, between, samples: chosen.length, exact: chosen.length === starts.length, graph: g,
    byRank: Int32Array.from(byRank), types: [...types].sort((a, b) => b[1] - a[1]),
  };
}

export interface Relied {
  entity: Entity;
  /** Rank and betweenness, as a share of the highest of the objects listed (0-100). */
  rank: number;
  between: number;
  /** Objects that depend on it directly. */
  dependents: number;
  /** Objects it depends on directly. */
  dependsOn: number;
}

/** Types that are infrastructure rather than something to look after one by one. */
const NOT_RANKED = new Set(["instance", "splunkCloudTenant", "host", "source", "field", "user"]);

/** The objects the most depends on (of one type, or any), by rank. */
export function topRelied(catalog: Catalog, r: Reliance, type = "", top = 100): Relied[] {
  const { rank, between, graph: g, byRank } = r;
  const shown: number[] = [];
  for (let i = 0; i < byRank.length && shown.length < top; i++) {
    const u = byRank[i];
    if (!type || catalog.entityOfNumber(u)?.type === type) shown.push(u);
  }
  const maxR = Math.max(...shown.map((u) => rank[u]), 0) || 1;
  const maxB = Math.max(...shown.map((u) => between[u]), 0) || 1;
  return shown.map((u) => ({
    entity: catalog.entityOfNumber(u)!,
    rank: Math.round((100 * rank[u]) / maxR),
    between: Math.round((100 * between[u]) / maxB),
    dependents: g.downStart[u + 1] - g.downStart[u],
    dependsOn: g.upStart[u + 1] - g.upStart[u],
  }));
}

// --- 6. Islands ---------------------------------------------------------------------------

/** Types that hold or bring indexed data. */
const DATA = new Set(["index", "input", "sourcetype", "source", "host", "forwarder"]);

export interface Island {
  size: number;
  /** Types in it, most first. */
  types: [string, number][];
  /** Its first members by name (up to 50). */
  members: Entity[];
}

export interface Islands {
  /** Connected groups of two or more, and the size of the largest. */
  groups: number;
  largest: number;
  /** Objects linked to nothing at all along dependencies. */
  unlinked: number;
  /** Groups that hold no indexed data: knowledge objects, searches and dashboards that only
   * refer to each other. Largest first. */
  islands: Island[];
}

export function findIslands(catalog: Catalog): Generator<void, Islands> {
  return shared(catalog, "islands", () => buildIslands(catalog));
}

function* buildIslands(catalog: Catalog): Generator<void, Islands> {
  const g = yield* dependencyGraph(catalog);
  const { n, downStart, down } = g;
  const parent = new Int32Array(n);
  for (let i = 0; i < n; i++) parent[i] = i;
  const root = (x: number) => {
    while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; }
    return x;
  };
  for (let u = 0; u < n; u++) {
    for (let j = downStart[u]; j < downStart[u + 1]; j++) {
      const a = root(u), b = root(down[j]);
      if (a !== b) parent[a < b ? b : a] = a < b ? a : b;
    }
    if (u % STEP === STEP - 1) yield;
  }
  const size = new Int32Array(n), data = new Uint8Array(n);
  let unlinked = 0;
  for (let u = 0; u < n; u++) {
    const e = catalog.entityOfNumber(u);
    if (!e) continue;
    if (degree(g, u) === 0) { unlinked++; continue; }
    const r = root(u);
    size[r]++;
    if (DATA.has(e.type)) data[r] = 1;
    if (u % STEP === STEP - 1) yield;
  }
  // Objects in no relationship at all have no number.
  for (const e of catalog.entities) if (catalog.numberOf(e.id) === undefined) unlinked++;
  yield;
  let largest = -1, groups = 0;
  for (let u = 0; u < n; u++) {
    if (size[u] < 2) continue;
    groups++;
    if (largest < 0 || size[u] > size[largest]) largest = u;
  }
  const by = new Map<number, { types: Map<string, number>; members: Entity[] }>();
  for (let u = 0; u < n; u++) {
    const e = catalog.entityOfNumber(u);
    if (!e || degree(g, u) === 0) continue;
    const r = root(u);
    if (data[r] || size[r] < 2) continue;
    let x = by.get(r);
    if (!x) by.set(r, (x = { types: new Map(), members: [] }));
    x.types.set(e.type, (x.types.get(e.type) ?? 0) + 1);
    // The first 50 by name, kept as they come (a large island is never sorted whole).
    keepFirst(x.members, e, 50);
    if (u % STEP === STEP - 1) yield;
  }
  const islands = [...by].map(([r, x]) => ({
    size: size[r],
    types: [...x.types].sort((a, b) => b[1] - a[1]),
    members: x.members,
  })).sort((a, b) => b.size - a.size || byName(a.members[0].name, b.members[0].name));
  return { groups, largest: largest < 0 ? 0 : size[largest], unlinked, islands };
}

const byName = new Intl.Collator().compare;

/** Adds ``e`` to ``list`` (sorted by name, at most ``max`` long) if it is among the first. */
function keepFirst(list: Entity[], e: Entity, max: number) {
  if (list.length === max && byName(e.name, list[max - 1].name) >= 0) return;
  let lo = 0, hi = list.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (byName(list[mid].name, e.name) <= 0) lo = mid + 1; else hi = mid; }
  list.splice(lo, 0, e);
  if (list.length > max) list.pop();
}

// --- 4. Near-duplicate searches ------------------------------------------------------------

const SEARCH_TYPES = ["savedSearch", "correlationSearch"];

/** A search's SPL as a set of word pairs: the same words in the same order, whatever the
 * spacing, quotes or case.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function splShingles(spl: string): Set<string> {
  const words = spl.toLowerCase().match(/[\w.:*=<>!-]+|\|/g) ?? [];
  const out = new Set<string>();
  for (let i = 0; i + 1 < words.length; i++) out.add(`${words[i]} ${words[i + 1]}`);
  if (words.length === 1) out.add(words[0]);
  return out;
}

/** @internal Exported for its tests: production code does not call it (knip --production). */
export function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size && !b.size) return 1;
  const [small, big] = a.size <= b.size ? [a, b] : [b, a];
  let both = 0;
  for (const x of small) if (big.has(x)) both++;
  return both / (a.size + b.size - both);
}

export interface DuplicateGroup {
  members: Entity[];
  /** The lowest similarity between two members linked as near duplicates (0-1). */
  similarity: number;
  /** Every member has the very same SPL (spacing and case aside). */
  identical: boolean;
}

const splOf = (e: Entity) => String((e.properties as { search?: unknown } | undefined)?.search ?? "");

/** 32-bit FNV-1a of a string, going on from ``h``. */
function hashOf(text: string, h = 0x811c9dc5): number {
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
  return h | 0;
}

/** splShingles as sorted, distinct 32-bit hashes: far less memory than strings at scale. */
function shingleHashes(spl: string): Int32Array {
  const words = spl.toLowerCase().match(/[\w.:*=<>!-]+|\|/g) ?? [];
  const wh = words.map((w) => hashOf(w));
  const out = new Int32Array(Math.max(words.length - 1, words.length === 1 ? 1 : 0));
  if (words.length === 1) out[0] = wh[0];
  for (let i = 0; i + 1 < words.length; i++) out[i] = hashOf(words[i + 1], Math.imul(wh[i] ^ 0x20, 0x01000193));
  out.sort();
  let k = 0;
  for (let i = 0; i < out.length; i++) if (!k || out[i] !== out[k - 1]) out[k++] = out[i];
  return out.subarray(0, k);
}

function jaccardSorted(a: Int32Array, b: Int32Array): number {
  if (!a.length && !b.length) return 1;
  let i = 0, j = 0, both = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { both++; i++; j++; } else if (a[i] < b[j]) i++; else j++;
  }
  return both / (a.length + b.length - both);
}

const normalSpl = (e: Entity) => splOf(e).toLowerCase().replace(/\s+/g, " ").trim();

/** Saved searches and detections on the same stack whose SPL is at least ``threshold``
 * alike (Jaccard similarity of word pairs), grouped; exact copies (spacing and case aside)
 * are found by their text, the rest by prefix filtering on their rarest word pairs. */
export function nearDuplicates(catalog: Catalog, threshold = 0.8): Generator<void, DuplicateGroup[]> {
  return threshold === 0.8 ? shared(catalog, "duplicates", () => buildDuplicates(catalog, threshold)) : buildDuplicates(catalog, threshold);
}

function* buildDuplicates(catalog: Catalog, threshold: number): Generator<void, DuplicateGroup[]> {
  const searches: Entity[] = [];
  let seen = 0;
  for (const t of SEARCH_TYPES) {
    for (const e of catalog.ofType(t)) {
      if (splOf(e).trim().length >= 20) searches.push(e);
      if (++seen % 5000 === 0) yield;
    }
  }
  const stackOf = new Map<string, number>();
  const stack = Int32Array.from(searches, (e) => {
    let k = stackOf.get(e.instance);
    if (k === undefined) stackOf.set(e.instance, (k = stackOf.size));
    return k;
  });
  const parent = searches.map((_, i) => i);
  const root = (x: number): number => {
    while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; }
    return x;
  };
  const join = (a: number, b: number) => { const ra = root(a), rb = root(b); if (ra !== rb) parent[rb] = ra; };
  const pairs: { a: number; b: number; sim: number }[] = [];
  // Exact copies (spacing and case aside) group at once, by a hash of the text checked
  // against the text: one of each takes part below.
  const normHash = new Int32Array(searches.length);
  const firstOf = new Map<number, number[]>();
  const reps: number[] = [];
  for (let i = 0; i < searches.length; i++) {
    const text = normalSpl(searches[i]);
    const h = (normHash[i] = hashOf(text, Math.imul(stack[i] + 1, 0x9e3779b1)));
    const same = firstOf.get(h);
    const f = same?.find((x) => stack[x] === stack[i] && normalSpl(searches[x]) === text);
    if (f === undefined) {
      if (same) same.push(i); else firstOf.set(h, [i]);
      reps.push(i);
    } else {
      join(f, i);
      pairs.push({ a: f, b: i, sim: 1 });
    }
    if (i % 2000 === 1999) yield;
  }
  firstOf.clear();
  const sets = new Map<number, Int32Array>();
  // Per stack: word pair -> searches having it.
  const postings = new Map<number, number[]>();
  let work = 0;
  for (const i of reps) {
    const set = shingleHashes(splOf(searches[i]));
    sets.set(i, set);
    const salt = Math.imul(stack[i] + 1, 0x9e3779b1);
    for (const w of set) {
      const k = w ^ salt;
      const list = postings.get(k);
      if (list) list.push(i); else postings.set(k, [i]);
    }
    if (++work % 2000 === 0) yield;
  }
  // Prefix filtering: two sets at least ``threshold`` alike share one of each set's rarest
  // |S| - ceil(t|S|) + 1 word pairs, so only those find candidates; however common a pair is.
  const counted = new Set<number>();
  for (const i of reps) {
    const set = sets.get(i)!;
    const salt = Math.imul(stack[i] + 1, 0x9e3779b1);
    // One order for every set (rarest first, then by the pair), as prefix filtering needs.
    const lists = Array.from(set, (w) => ({ w, list: postings.get(w ^ salt)! }))
      .sort((a, b) => a.list.length - b.list.length || a.w - b.w).map((x) => x.list);
    const prefix = set.length - Math.ceil(threshold * set.length) + 1;
    counted.clear();
    for (const list of lists.slice(0, Math.max(1, prefix))) {
      for (const j of list) {
        if (++work % 20_000 === 0) yield;
        if (j <= i || counted.has(j) || stack[j] !== stack[i]) continue;
        counted.add(j);
        const other = sets.get(j)!;
        if (Math.min(set.length, other.length) / Math.max(set.length, other.length) < threshold) continue;
        const sim = jaccardSorted(set, other);
        if (sim < threshold) continue;
        pairs.push({ a: i, b: j, sim });
        join(i, j);
      }
    }
    if (++work % 500 === 0) yield;
  }
  sets.clear();
  postings.clear();
  const groups = new Map<number, { members: Set<number>; sim: number }>();
  for (const p of pairs) {
    const r = root(p.a);
    const g = groups.get(r) ?? { members: new Set<number>(), sim: 1 };
    g.members.add(p.a).add(p.b);
    g.sim = Math.min(g.sim, p.sim);
    groups.set(r, g);
  }
  return [...groups.values()].map((g) => {
    const idx = [...g.members];
    return {
      members: idx.map((i) => searches[i]).sort((a, b) => a.name.localeCompare(b.name)),
      similarity: g.sim,
      identical: idx.every((i) => normHash[i] === normHash[idx[0]]),
    };
  }).sort((a, b) => Number(b.identical) - Number(a.identical) || b.similarity - a.similarity || b.members.length - a.members.length
    || a.members[0].instance.localeCompare(b.members[0].instance) || a.members[0].name.localeCompare(b.members[0].name));
}

// --- 3. What two objects have in common ---------------------------------------------------

export interface Shared {
  entity: Entity;
  /** Links from the first object and from the second. */
  a: number;
  b: number;
  /** Busy: reached, but not followed further. */
  busy: boolean;
}

export interface CommonGround {
  /** What both depend on (upstream), nearest first. */
  up: Shared[];
  /** What depends on both (downstream), nearest first. */
  down: Shared[];
  /** Busy objects met and not gone through. */
  busy: Entity[];
  /** More than ``limit`` of each: the lists are the nearest. */
  upMore: boolean;
  downMore: boolean;
}

/** ``ends`` (the two picked) are always gone through, and never called busy. */
function reachFrom(g: DepGraph, s: number, upward: boolean, maxDepth: number, maxLinks: number, busy: Set<number>, ends: number[]): Map<number, number> {
  const start = upward ? g.upStart : g.downStart, adj = upward ? g.up : g.down;
  const dist = new Map<number, number>([[s, 0]]);
  let front = [s];
  for (let d = 1; d <= maxDepth && front.length; d++) {
    const next: number[] = [];
    for (const u of front) {
      for (let j = start[u]; j < start[u + 1]; j++) {
        const w = adj[j];
        if (dist.has(w)) continue;
        dist.set(w, d);
        // Busy: noted when reached (also at the last step), not gone on through.
        if (degree(g, w) > maxLinks && !ends.includes(w)) busy.add(w); else next.push(w);
      }
    }
    front = next;
  }
  return dist;
}

/** What two objects both depend on, and what depends on both (HugeGraph's "crosspoints"):
 * within ``maxDepth`` links, not going on through busy objects unless ``maxLinks`` allows.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function commonGround(catalog: Catalog, aId: string, bId: string, maxDepth = 6, maxLinks = BUSY_LINKS, limit = 200): CommonGround {
  return finishWork(commonGroundSteps(catalog, aId, bId, maxDepth, maxLinks, limit));
}

/** commonGround a step at a time (useSliced): with busy objects gone through, a walk can meet
 * most of a large catalog. */
export function* commonGroundSteps(catalog: Catalog, aId: string, bId: string, maxDepth = 6, maxLinks = BUSY_LINKS, limit = 200): Generator<void, CommonGround> {
  const g = yield* dependencyGraph(catalog);
  const a = catalog.numberOf(aId), b = catalog.numberOf(bId);
  if (a === undefined || b === undefined || a === b) return { up: [], down: [], busy: [], upMore: false, downMore: false };
  const busy = new Set<number>();
  const side = (da: Map<number, number>, db: Map<number, number>): Shared[] => {
    const out: Shared[] = [];
    for (const [u, x] of da) {
      const y = db.get(u);
      if (y === undefined || u === a || u === b) continue;
      const e = catalog.entityOfNumber(u);
      if (e) out.push({ entity: e, a: x, b: y, busy: busy.has(u) });
    }
    return out.sort((p, q) => Math.max(p.a, p.b) - Math.max(q.a, q.b) || p.a + p.b - (q.a + q.b) || p.entity.name.localeCompare(q.entity.name)).slice(0, limit + 1);
  };
  const upA = reachFrom(g, a, true, maxDepth, maxLinks, busy, [a, b]);
  yield;
  const upB = reachFrom(g, b, true, maxDepth, maxLinks, busy, [a, b]);
  yield;
  const up = side(upA, upB);
  const downA = reachFrom(g, a, false, maxDepth, maxLinks, busy, [a, b]);
  yield;
  const downB = reachFrom(g, b, false, maxDepth, maxLinks, busy, [a, b]);
  yield;
  const down = side(downA, downB);
  return { up: up.slice(0, limit), down: down.slice(0, limit), upMore: up.length > limit, downMore: down.length > limit, busy: [...busy].flatMap((u) => { const e = catalog.entityOfNumber(u); return e ? [e] : []; }) };
}

function finishWork<T>(run: Generator<void, T>): T {
  for (;;) {
    const r = run.next();
    if (r.done) return r.value;
  }
}

// --- 8. Chains of a given shape -----------------------------------------------------------

export interface ChainTemplate {
  id: string;
  label: string;
  /** Where chains start, what they may pass through, and where they end (entity types). */
  from: string[];
  via: string[];
  to: string[];
  /** Relationship types followed as well, from the stored source to its target (a detection
   * triggers an alert action: control, not data). */
  also?: string[];
  /** Which objects of the end types count as ends (all of them when not given). */
  end?: (e: Entity) => boolean;
  /** Which objects of the start types the chain starts from (all of them when not given). */
  start?: (e: Entity) => boolean;
  about: string;
}

export const CHAINS: ChainTemplate[] = [
  {
    id: "data-detections", label: "Indexed data to detections",
    from: ["index"], via: ["index", "sourcetype", "dataModel", "macro", "eventtype", "tag", "savedSearch", "lookup", "kvCollection"], to: ["correlationSearch"],
    about: "Which indexes some detection reads, directly or through data models, macros, event types and summary searches: indexes that reach none are data no detection looks at.",
  },
  {
    id: "inputs-indexes", label: "Inputs to indexes",
    from: ["input"], via: ["forwarder", "transform", "sourcetype"], to: ["index"],
    about: "Which inputs are known to land in an index: an input that reaches none sends to an index that does not exist, or to one the build could not tell.",
  },
  {
    id: "detections-response", label: "Detections to responses",
    from: ["correlationSearch"], via: ["findingType", "riskRule", "soarLabel", "savedSearch"], to: ["adaptiveResponseAction", "soarPlaybook"],
    also: ["triggers"],
    about: "Which detections start an alert action or a SOAR playbook, directly or through findings, risk and labels.",
  },
  {
    id: "lookups-dashboards", label: "Lookups to dashboards",
    from: ["lookup", "kvCollection"], via: ["lookup", "kvCollection", "savedSearch", "macro", "automaticLookup", "dataModel", "eventtype", "transform"], to: ["dashboard"],
    about: "Which lookups and collections end up on a dashboard: those that reach none may be kept up to date for nothing.",
  },
];

export interface ChainRow {
  start: Entity;
  /** Ends reached (up to ``maxEnds``; capped when there may be more). */
  ends: number;
  capped: boolean;
  /** The shortest chain to an end, from the start. */
  example?: Entity[];
}

/** For every object a chain starts from: whether it reaches an end, through allowed types only. */
export function followChains(catalog: Catalog, t: ChainTemplate, maxDepth = 8, maxLinks = BUSY_LINKS * 5, maxEnds = 50, budget = 50_000): Generator<void, ChainRow[]> {
  const usual = maxDepth === 8 && maxLinks === BUSY_LINKS * 5 && maxEnds === 50 && budget === 50_000 && CHAINS.includes(t);
  const run = () => buildChains(catalog, t, maxDepth, maxLinks, maxEnds, budget);
  return usual ? shared(catalog, `chain:${t.id}`, run) : run();
}

function* buildChains(catalog: Catalog, t: ChainTemplate, maxDepth: number, maxLinks: number, maxEnds: number, budget: number): Generator<void, ChainRow[]> {
  const g = yield* dependencyGraph(catalog);
  // Each object's part in the chain, looked up once: 1 passed through, 2 an end.
  const role = new Uint8Array(g.n);
  const via = new Set(t.via), to = new Set(t.to), also = new Set(t.also ?? []);
  for (let u = 0; u < g.n; u++) {
    const ent = catalog.entityOfNumber(u), ty = ent?.type ?? "";
    role[u] = to.has(ty) && (!t.end || (ent && t.end(ent))) ? 2 : via.has(ty) ? 1 : 0;
    if (u % STEP === STEP - 1) yield;
  }
  const rows: ChainRow[] = [];
  const starts = t.from.flatMap((ty) => catalog.ofType(ty)).filter((e) => !t.start || t.start(e));
  // Where each object was reached from, for the current start only (a stamp per start).
  const prev = new Int32Array(g.n), seen = new Int32Array(g.n);
  let stampNow = 0, work = 0;
  for (const start of starts) {
    const s = catalog.numberOf(start.id);
    if (s === undefined) { rows.push({ start, ends: 0, capped: false }); continue; }
    stampNow++;
    seen[s] = stampNow;
    prev[s] = -1;
    let front = [s], ends = 0, capped = false, first = -1, looked = 0;
    const visit = (w: number, u: number) => {
      if (seen[w] === stampNow) return;
      if (role[w] === 2) {
        // One more than shown: there are more.
        if (ends === maxEnds) { capped = true; return; }
        seen[w] = stampNow;
        prev[w] = u;
        if (first < 0) first = w;
        ends++;
      } else if (role[w] === 1) {
        seen[w] = stampNow;
        prev[w] = u;
        next.push(w);
      }
    };
    let next: number[] = [];
    for (let d = 1; d <= maxDepth && front.length && !capped; d++) {
      next = [];
      for (const u of front) {
        if (u !== s && degree(g, u) > maxLinks) continue;
        for (let j = g.downStart[u]; j < g.downStart[u + 1] && !capped; j++) visit(g.down[j], u);
        let links = g.downStart[u + 1] - g.downStart[u];
        if (also.size && !capped) {
          catalog.eachLink(catalog.edges.ids[u], true, (type, _o, otherId) => {
            links++;
            if (!also.has(type)) return;
            const w = catalog.numberOf(otherId);
            if (w !== undefined) visit(w, u);
          });
        }
        looked += links;
        if ((work += links) >= 20_000) { work = 0; yield; }
        if (capped || looked > budget) { capped = capped || looked > budget; break; }
      }
      front = next;
    }
    let example: Entity[] | undefined;
    if (first >= 0) {
      example = [];
      for (let u = first; u >= 0; u = prev[u]) { const e = catalog.entityOfNumber(u); if (e) example.unshift(e); }
    }
    rows.push({ start, ends, capped, ...(example ? { example } : {}) });
    if (rows.length % 1000 === 0) yield;
  }
  return rows.sort((a, b) => Number(a.ends > 0) - Number(b.ends > 0) || b.ends - a.ends || a.start.name.localeCompare(b.start.name));
}
