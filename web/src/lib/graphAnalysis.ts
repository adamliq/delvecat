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

/** Work between pauses. */
const STEP = 200_000;

/** Objects with more links than this are "busy" (an index every search reads, an app with
 * thousands of objects): walks note them but do not go on through them, unless asked to. */
export const BUSY_LINKS = 2000;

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

const graphs = new WeakMap<Catalog, DepGraph>();

/** The catalog's dependency graph, both ways, each pair once. */
export function* dependencyGraph(catalog: Catalog): Generator<void, DepGraph> {
  const hit = graphs.get(catalog);
  if (hit) return hit;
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
  let kept = 0;
  for (let u = 0; u < n; u++) {
    for (let j = cnt[u]; j < cnt[u + 1]; j++) {
      const w = raw[j];
      if (stamp[w] === u + 1) continue;
      stamp[w] = u + 1;
      raw[kept++] = w;
      upStart[w + 1]++;
    }
    downStart[u + 1] = kept;
    if (u % STEP === STEP - 1) yield;
  }
  const down = raw.slice(0, kept);
  for (let i = 0; i < n; i++) upStart[i + 1] += upStart[i];
  const up = new Int32Array(kept), uk = upStart.slice(0, n);
  for (let u = 0; u < n; u++) for (let j = downStart[u]; j < downStart[u + 1]; j++) up[uk[down[j]]++] = u;
  const g = { n, downStart, down, upStart, up };
  graphs.set(catalog, g);
  return g;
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

export type LoopKind = "definitions" | "roles" | "feedback" | "selfUpdating" | "other";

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
  selfUpdating: {
    label: "Searches that read what they write", tone: "info",
    about: "One search and the lookup, summary index or collection it both reads and writes: usually a tracker kept up to date on purpose.",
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
}

function loopKind(members: Entity[]): LoopKind {
  if (members.every((e) => DEFINITION.has(e.type))) return "definitions";
  if (members.every((e) => e.type === "role")) return "roles";
  const searches = members.filter((e) => SEARCHING.has(e.type)).length;
  if (searches === 1 && members.length === 2) return "selfUpdating";
  if (searches >= 1) return "feedback";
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

const LOOP_ORDER: LoopKind[] = ["definitions", "roles", "feedback", "other", "selfUpdating"];
const MAX_MEMBERS = 300;

/** Every loop in the catalog: in the dependency graph, in role inheritance, and objects that
 * use themselves (a macro calling itself). Most serious first, then largest. */
const loopsKept = new WeakMap<Catalog, Loop[]>();

export function* findLoops(catalog: Catalog): Generator<void, Loop[]> {
  const kept = loopsKept.get(catalog);
  if (kept) return kept;
  const g = yield* dependencyGraph(catalog);
  const loops: Loop[] = [];
  const make = (nums: number[], start: Int32Array, adj: Int32Array, kind?: LoopKind) => {
    const ordered = nums.length > MAX_MEMBERS ? nums.slice(0, MAX_MEMBERS) : loopOrder(nums, start, adj, catalog);
    const members = ordered.flatMap((u) => { const e = catalog.entityOfNumber(u); return e ? [e] : []; });
    if (members.length) loops.push({ kind: kind ?? loopKind(members), members, size: nums.length });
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
  loopsKept.set(catalog, loops);
  return loops;
}

/** The loops an object is in (its page's note). */
export function loopsOf(loops: Loop[], id: string): Loop[] {
  return loops.filter((l) => l.members.some((e) => e.id === id));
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
}

const reliances = new WeakMap<Catalog, Reliance>();

/** Starting objects for betweenness: every one in a small catalog, fewer as it grows (about
 * 40 million steps in all), never fewer than 32. */
const sampleCount = (starts: number, size: number) => Math.min(starts, Math.max(32, Math.floor(40_000_000 / Math.max(1, size))));

export function* reliance(catalog: Catalog, samples?: number, iterations = 30, damping = 0.85): Generator<void, Reliance> {
  const hit = reliances.get(catalog);
  if (hit) return hit;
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
      between[w] += delta[w];
    }
    for (let i = 0; i < tail; i++) { const u = order[i]; dist[u] = -1; sigma[u] = 0; delta[u] = 0; }
    yield;
  }
  const r = { rank, between, samples: chosen.length, exact: chosen.length === starts.length, graph: g };
  reliances.set(catalog, r);
  return r;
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
  const { rank, between, graph: g } = r;
  const pick: number[] = [];
  for (let u = 0; u < g.n; u++) {
    if (g.downStart[u] === g.downStart[u + 1]) continue;
    const e = catalog.entityOfNumber(u);
    if (!e || NOT_RANKED.has(e.type) || (type && e.type !== type)) continue;
    pick.push(u);
  }
  pick.sort((a, b) => rank[b] - rank[a]);
  const shown = pick.slice(0, top);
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

/** The types ranked, with how many objects of each feed something. */
export function rankedTypes(catalog: Catalog, g: DepGraph): [string, number][] {
  const by = new Map<string, number>();
  for (let u = 0; u < g.n; u++) {
    if (g.downStart[u] === g.downStart[u + 1]) continue;
    const e = catalog.entityOfNumber(u);
    if (e && !NOT_RANKED.has(e.type)) by.set(e.type, (by.get(e.type) ?? 0) + 1);
  }
  return [...by].sort((a, b) => b[1] - a[1]);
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
  /** Groups apart from the largest that hold no indexed data: knowledge objects, searches and
   * dashboards that only refer to each other. Largest first. */
  islands: Island[];
}

export function* findIslands(catalog: Catalog): Generator<void, Islands> {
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
  }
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
    if (r === largest || data[r] || size[r] < 2) continue;
    let x = by.get(r);
    if (!x) by.set(r, (x = { types: new Map(), members: [] }));
    x.types.set(e.type, (x.types.get(e.type) ?? 0) + 1);
    x.members.push(e);
  }
  const islands = [...by].map(([r, x]) => ({
    size: size[r],
    types: [...x.types].sort((a, b) => b[1] - a[1]),
    members: x.members.sort((a, b) => a.name.localeCompare(b.name)).slice(0, 50),
  })).sort((a, b) => b.size - a.size || a.members[0].name.localeCompare(b.members[0].name));
  return { groups, largest: largest < 0 ? 0 : size[largest], unlinked, islands };
}

// --- 4. Near-duplicate searches ------------------------------------------------------------

const SEARCH_TYPES = ["savedSearch", "correlationSearch"];

/** A search's SPL as a set of word pairs: the same words in the same order, whatever the
 * spacing, quotes or case. */
export function splShingles(spl: string): Set<string> {
  const words = spl.toLowerCase().match(/[\w.:*=<>!-]+|\|/g) ?? [];
  const out = new Set<string>();
  for (let i = 0; i + 1 < words.length; i++) out.add(`${words[i]} ${words[i + 1]}`);
  if (words.length === 1) out.add(words[0]);
  return out;
}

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

/** Saved searches and detections on the same stack whose SPL is at least ``threshold``
 * alike (Jaccard similarity of word pairs), grouped. Word pairs most searches share
 * (``index=main``) do not make two searches candidates, but still count in the score. */
const dupsKept = new WeakMap<Catalog, DuplicateGroup[]>();

export function* nearDuplicates(catalog: Catalog, threshold = 0.8, common = 50): Generator<void, DuplicateGroup[]> {
  const usual = threshold === 0.8 && common === 50;
  const kept = usual ? dupsKept.get(catalog) : undefined;
  if (kept) return kept;
  const searches = SEARCH_TYPES.flatMap((t) => catalog.ofType(t)).filter((e) => splOf(e).trim().length >= 20);
  const sets = searches.map((e) => splShingles(splOf(e)));
  const norm = searches.map((e) => splOf(e).toLowerCase().replace(/\s+/g, " ").trim());
  yield;
  // Per stack: word pair -> searches having it.
  const postings = new Map<string, number[]>();
  searches.forEach((e, i) => {
    for (const s of sets[i]) {
      const k = `${e.instance}\u0000${s}`;
      const list = postings.get(k);
      if (list) list.push(i); else postings.set(k, [i]);
    }
  });
  yield;
  const parent = searches.map((_, i) => i);
  const root = (x: number): number => (parent[x] === x ? x : (parent[x] = root(parent[x])));
  const pairs: { a: number; b: number; sim: number }[] = [];
  const counts = new Map<number, number>();
  for (let i = 0; i < searches.length; i++) {
    counts.clear();
    for (const s of sets[i]) {
      const list = postings.get(`${searches[i].instance}\u0000${s}`)!;
      if (list.length > common) continue;
      for (const j of list) if (j > i) counts.set(j, (counts.get(j) ?? 0) + 1);
    }
    for (const [j] of counts) {
      const a = sets[i].size, b = sets[j].size;
      if (Math.min(a, b) / Math.max(a, b) < threshold) continue;
      const sim = jaccard(sets[i], sets[j]);
      if (sim < threshold) continue;
      pairs.push({ a: i, b: j, sim });
      const ra = root(i), rb = root(j);
      if (ra !== rb) parent[rb] = ra;
    }
    if (i % 500 === 499) yield;
  }
  const groups = new Map<number, { members: Set<number>; sim: number }>();
  for (const p of pairs) {
    const r = root(p.a);
    const g = groups.get(r) ?? { members: new Set<number>(), sim: 1 };
    g.members.add(p.a).add(p.b);
    g.sim = Math.min(g.sim, p.sim);
    groups.set(r, g);
  }
  const out = [...groups.values()].map((g) => {
    const idx = [...g.members];
    return {
      members: idx.map((i) => searches[i]).sort((a, b) => a.name.localeCompare(b.name)),
      similarity: g.sim,
      identical: idx.every((i) => norm[i] === norm[idx[0]]),
    };
  }).sort((a, b) => Number(b.identical) - Number(a.identical) || b.similarity - a.similarity || b.members.length - a.members.length);
  if (usual) dupsKept.set(catalog, out);
  return out;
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
}

function reachFrom(g: DepGraph, s: number, upward: boolean, maxDepth: number, maxLinks: number, busy: Set<number>): Map<number, number> {
  const start = upward ? g.upStart : g.downStart, adj = upward ? g.up : g.down;
  const dist = new Map<number, number>([[s, 0]]);
  let front = [s];
  for (let d = 1; d <= maxDepth && front.length; d++) {
    const next: number[] = [];
    for (const u of front) {
      if (u !== s && degree(g, u) > maxLinks) { busy.add(u); continue; }
      for (let j = start[u]; j < start[u + 1]; j++) {
        const w = adj[j];
        if (dist.has(w)) continue;
        dist.set(w, d);
        next.push(w);
      }
    }
    front = next;
  }
  return dist;
}

/** What two objects both depend on, and what depends on both (HugeGraph's "crosspoints"):
 * within ``maxDepth`` links, not going on through busy objects unless ``maxLinks`` allows. */
export function commonGround(catalog: Catalog, aId: string, bId: string, maxDepth = 6, maxLinks = BUSY_LINKS, limit = 200): CommonGround {
  const g = finishGraph(catalog);
  const a = catalog.numberOf(aId), b = catalog.numberOf(bId);
  if (a === undefined || b === undefined || a === b) return { up: [], down: [], busy: [] };
  const busy = new Set<number>();
  const side = (upward: boolean): Shared[] => {
    const da = reachFrom(g, a, upward, maxDepth, maxLinks, busy), db = reachFrom(g, b, upward, maxDepth, maxLinks, busy);
    const out: Shared[] = [];
    for (const [u, x] of da) {
      const y = db.get(u);
      if (y === undefined || u === a || u === b) continue;
      const e = catalog.entityOfNumber(u);
      if (e) out.push({ entity: e, a: x, b: y, busy: busy.has(u) });
    }
    return out.sort((p, q) => Math.max(p.a, p.b) - Math.max(q.a, q.b) || p.a + p.b - (q.a + q.b) || p.entity.name.localeCompare(q.entity.name)).slice(0, limit);
  };
  const up = side(true), down = side(false);
  return { up, down, busy: [...busy].flatMap((u) => { const e = catalog.entityOfNumber(u); return e ? [e] : []; }) };
}

function finishGraph(catalog: Catalog): DepGraph {
  const run = dependencyGraph(catalog);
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
  about: string;
}

export const CHAINS: ChainTemplate[] = [
  {
    id: "data-detections", label: "Indexed data to detections",
    from: ["index"], via: ["sourcetype", "dataModel", "macro", "eventtype", "tag", "savedSearch", "lookup", "kvCollection"], to: ["correlationSearch"],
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
    from: ["lookup", "kvCollection"], via: ["savedSearch", "macro", "automaticLookup", "dataModel", "eventtype", "transform"], to: ["dashboard"],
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
export function* followChains(catalog: Catalog, t: ChainTemplate, maxDepth = 8, maxLinks = BUSY_LINKS * 5, maxEnds = 50, budget = 50_000): Generator<void, ChainRow[]> {
  const g = yield* dependencyGraph(catalog);
  const via = new Set(t.via), to = new Set(t.to), also = new Set(t.also ?? []);
  const typeOfNum = (u: number) => catalog.entityOfNumber(u)?.type ?? "";
  const rows: ChainRow[] = [];
  const starts = t.from.flatMap((ty) => catalog.ofType(ty));
  let work = 0;
  for (const start of starts) {
    const s = catalog.numberOf(start.id);
    if (s === undefined) { rows.push({ start, ends: 0, capped: false }); continue; }
    const prev = new Map<number, number>([[s, -1]]);
    let front = [s], ends = 0, capped = false, first = -1, looked = 0;
    for (let d = 1; d <= maxDepth && front.length && !capped; d++) {
      const next: number[] = [];
      for (const u of front) {
        if (u !== s && degree(g, u) > maxLinks) continue;
        const visit = (w: number) => {
          if (prev.has(w)) return;
          const ty = typeOfNum(w);
          if (to.has(ty)) {
            prev.set(w, u);
            if (first < 0) first = w;
            if (++ends >= maxEnds) capped = true;
          } else if (via.has(ty)) {
            prev.set(w, u);
            next.push(w);
          }
        };
        for (let j = g.downStart[u]; j < g.downStart[u + 1] && !capped; j++) visit(g.down[j]);
        if (also.size && !capped) {
          catalog.eachLink(catalog.edges.ids[u], true, (type, _o, otherId) => {
            if (!also.has(type)) return;
            const w = catalog.numberOf(otherId);
            if (w !== undefined) visit(w);
          });
        }
        looked += g.downStart[u + 1] - g.downStart[u];
        if (capped || looked > budget) { capped = capped || looked > budget; break; }
      }
      front = next;
      if (++work % 50 === 0) yield;
    }
    let example: Entity[] | undefined;
    if (first >= 0) {
      example = [];
      for (let u = first; u >= 0; u = prev.get(u)!) { const e = catalog.entityOfNumber(u); if (e) example.unshift(e); }
    }
    rows.push({ start, ends, capped, ...(example ? { example } : {}) });
  }
  return rows.sort((a, b) => Number(a.ends > 0) - Number(b.ends > 0) || b.ends - a.ends || a.start.name.localeCompare(b.start.name));
}
