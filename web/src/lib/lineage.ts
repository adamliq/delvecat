import type { EdgeType, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { finish } from "./sliced";

/**
 * Lineage follows data flow. "feeds" and "writes" point downstream already;
 * "reads", "uses" and "mapsTo" point from the consumer to its source, so they
 * are reversed. Structural edges (contains, memberOf, grantsAccess, ...) are not
 * lineage.
 */
const FLOW: Partial<Record<EdgeType, "forward" | "reverse">> = {
  feeds: "forward",
  writes: "forward",
  triggers: "forward",
  accelerates: "forward",
  deploys: "forward",
  reads: "reverse",
  uses: "reverse",
  mapsTo: "reverse",
  drillsInto: "reverse",
};

export interface FlowEdge {
  from: string; // upstream
  to: string; // downstream
  type: EdgeType;
}

interface Flow {
  down: Map<string, FlowEdge[]>;
  up: Map<string, FlowEdge[]>;
}

const cache = new WeakMap<Catalog, Flow>();

/** Builds the flow index, yielding every 100,000 relationships (flowLater pauses there). */
function* buildFlow(catalog: Catalog): Generator<void, Flow> {
  const f: Flow = { down: new Map(), up: new Map() };
  const edges = catalog.bundle.edges;
  for (let i = 0; i < edges.length; i++) {
    if (i % 100_000 === 99_999) yield;
    const e = edges[i];
    const dir = FLOW[e.type];
    if (!dir) continue;
    // A relationship stored the way data flows is its own flow edge (no copy: there can be
    // millions); only one stored the other way round is turned.
    const fe: FlowEdge = dir === "forward" ? e : { from: e.to, to: e.from, type: e.type };
    if (fe.from === fe.to) continue;
    (f.down.get(fe.from) ?? f.down.set(fe.from, []).get(fe.from)!).push(fe);
    (f.up.get(fe.to) ?? f.up.set(fe.to, []).get(fe.to)!).push(fe);
  }
  return f;
}

export function flow(catalog: Catalog): Flow {
  let f = cache.get(catalog);
  if (f) return f;
  const run = buildFlow(catalog);
  for (;;) { const r = run.next(); if (r.done) { f = r.value; break; } }
  cache.set(catalog, f);
  return f;
}

/** The flow index, built a part at a time with pauses between (hundreds of milliseconds at
 * 2 million relationships), for work done after the page appears. Callers while it is
 * being built share the one build. */
export function flowLater(catalog: Catalog): Promise<Flow> {
  const have = cache.get(catalog);
  if (have) return Promise.resolve(have);
  let p = building.get(catalog);
  if (!p) {
    p = (async () => {
      const run = buildFlow(catalog);
      for (;;) {
        const done = cache.get(catalog);
        if (done) return done; // built meanwhile by flow()
        const r = run.next();
        if (r.done) { cache.set(catalog, r.value); return r.value; }
        await new Promise<void>((resolve) => setTimeout(resolve, 0));
      }
    })().finally(() => building.delete(catalog));
    building.set(catalog, p);
  }
  return p;
}
const building = new WeakMap<Catalog, Promise<Flow>>();

function walk(map: Map<string, FlowEdge[]>, start: string, depth: number, next: (e: FlowEdge) => string) {
  return finish(walkSteps(map, start, depth, next));
}

/** Objects visited between the points a walk may pause at (runSliced). */
const WALK_STEP = 2000;

function* walkSteps(map: Map<string, FlowEdge[]>, start: string, depth: number, next: (e: FlowEdge) => string): Generator<void, Map<string, number>> {
  const level = new Map<string, number>([[start, 0]]);
  let frontier = [start];
  let steps = 0;
  for (let d = 1; d <= depth && frontier.length; d++) {
    const nextFrontier: string[] = [];
    for (const id of frontier) {
      if (++steps % WALK_STEP === 0) yield;
      for (const e of map.get(id) ?? []) {
        const n = next(e);
        if (!level.has(n)) {
          level.set(n, d);
          nextFrontier.push(n);
        }
      }
    }
    frontier = nextFrontier;
  }
  level.delete(start);
  return level;
}

export interface LineageGraph {
  nodes: { entity: Entity; level: number }[];
  edges: FlowEdge[];
  hasMoreUp: boolean;
  hasMoreDown: boolean;
}

/** Nodes within `up`/`down` hops; level < 0 upstream, 0 the entity, > 0 downstream. */
export function lineageGraph(catalog: Catalog, id: string, up: number, down: number): LineageGraph {
  const f = flow(catalog);
  const upstream = walk(f.up, id, up, (e) => e.from);
  const downstream = walk(f.down, id, down, (e) => e.to);
  const levels = new Map<string, number>([[id, 0]]);
  upstream.forEach((d, n) => levels.set(n, -d));
  downstream.forEach((d, n) => {
    if (!levels.has(n)) levels.set(n, d);
  });
  const nodes = [...levels.entries()]
    .map(([n, level]) => ({ entity: catalog.byId.get(n)!, level }))
    .filter((n) => n.entity);
  const ids = new Set(nodes.map((n) => n.entity.id));
  const edges: FlowEdge[] = [];
  const seen = new Set<string>();
  for (const n of ids) {
    for (const e of f.down.get(n) ?? []) {
      const key = `${e.from}|${e.to}|${e.type}`;
      if (ids.has(e.to) && !seen.has(key)) {
        seen.add(key);
        edges.push(e);
      }
    }
  }
  // Layer by longest path so every source sits left of what it feeds (bounded for cycles).
  const level = new Map(nodes.map((n) => [n.entity.id, n.level]));
  for (let pass = 0; pass < nodes.length; pass++) {
    let changed = false;
    for (const e of edges) {
      const lf = level.get(e.from)!, lt = level.get(e.to)!;
      if (lf < 0 && lt <= 0 && lf > lt - 1) {
        level.set(e.from, lt - 1);
        changed = true;
      } else if (lt > 0 && lf >= 0 && lt < lf + 1) {
        level.set(e.to, lf + 1);
        changed = true;
      }
    }
    if (!changed) break;
  }
  nodes.forEach((n) => (n.level = level.get(n.entity.id)!));

  const edgeOf = (map: Map<string, FlowEdge[]>, levelsAt: Map<string, number>, depth: number, next: (e: FlowEdge) => string) =>
    [...levelsAt.entries()].some(([n, d]) => d === depth && (map.get(n) ?? []).some((e) => !levels.has(next(e))));
  return {
    nodes,
    edges,
    hasMoreUp: edgeOf(f.up, upstream, up, (e) => e.from),
    hasMoreDown: edgeOf(f.down, downstream, down, (e) => e.to),
  };
}

/** Everything downstream of an entity (what could break if it changes). */
export function impact(catalog: Catalog, id: string, maxDepth = 20): Entity[] {
  const down = walk(flow(catalog).down, id, maxDepth, (e) => e.to);
  return [...down.keys()].map((n) => catalog.byId.get(n)!).filter(Boolean);
}

export interface Reached {
  entity: Entity;
  depth: number;
  via?: Entity; // the object it was reached through (undefined at depth 1)
}

/** Objects reached at one distance, of one type. ``items`` are in name order once
 * ``sorted``; before that, in the order the walk met them. */
export interface ReachGroup {
  depth: number;
  type: Entity["type"];
  items: Reached[];
  sorted: boolean;
}

/** Everything reached, in groups by hops then type (the order reach() lists them in). */
export interface ReachGroups {
  total: number;
  groups: ReachGroup[];
  /** Every group in order, once someone asked for the whole list. */
  list?: Reached[];
}

// The last few results (an object's Overview, Lineage tab and back again ask for
// the same lists; on large catalogs each takes a few hundred ms).
const reached = new WeakMap<Catalog, Map<string, ReachGroups>>();
const REACH_KEEP = 8;

/** Everything reachable downstream ("impact") or upstream, grouped by hops and type. Names
 * within a group are sorted only when asked for (reachFirst), so a list that shows a few
 * of 100,000 objects does not sort them all. Shared with later callers: do not change it. */
export function reachGroups(catalog: Catalog, id: string, direction: "down" | "up", maxDepth = 20): ReachGroups {
  let kept = reached.get(catalog);
  if (!kept) reached.set(catalog, (kept = new Map()));
  const key = `${direction}|${maxDepth}|${id}`;
  const hit = kept.get(key);
  if (hit) {
    kept.delete(key); // most recently used last
    kept.set(key, hit);
    return hit;
  }
  return finish(reachGroupsSteps(catalog, id, direction, maxDepth));
}

/** reachGroups if already worked out (else undefined). */
export function reachGroupsKnown(catalog: Catalog, id: string, direction: "down" | "up", maxDepth = 20): ReachGroups | undefined {
  return reached.get(catalog)?.get(`${direction}|${maxDepth}|${id}`);
}

/** reachGroups a step at a time (useSliced): from an index of a large catalog the walk meets
 * hundreds of thousands of objects. */
export function* reachGroupsSteps(catalog: Catalog, id: string, direction: "down" | "up", maxDepth = 20): Generator<void, ReachGroups> {
  const known = reachGroupsKnown(catalog, id, direction, maxDepth);
  if (known) return known;
  const result = yield* reachUncached(catalog, id, direction, maxDepth);
  let kept = reached.get(catalog);
  if (!kept) reached.set(catalog, (kept = new Map()));
  kept.set(`${direction}|${maxDepth}|${id}`, result);
  if (kept.size > REACH_KEEP) kept.delete(kept.keys().next().value!);
  return result;
}

/** Everything reachable downstream ("impact") or upstream, with hop count and path: by
 * hops, then type, then name. The list is shared with later callers: do not change it. */
export function reach(catalog: Catalog, id: string, direction: "down" | "up", maxDepth = 20): Reached[] {
  const g = reachGroups(catalog, id, direction, maxDepth);
  return (g.list ??= reachFirst(g.groups, Infinity));
}

const byReachedName = (a: Reached, b: Reached) => reachOrder(a.entity.name, b.entity.name);

/** The first ``n`` objects of these groups, in the order reach() lists them. A group is
 * sorted in full only when most of it is wanted; for a few of many, the few are picked
 * out in one pass. */
export function reachFirst(groups: readonly ReachGroup[], n: number): Reached[] {
  const out: Reached[] = [];
  for (const g of groups) {
    const want = n - out.length;
    if (want <= 0) break;
    if (!g.sorted && want * 8 < g.items.length) {
      for (const r of firstFew(g.items, want)) out.push(r);
      break;
    }
    if (!g.sorted) {
      g.items.sort(byReachedName);
      g.sorted = true;
    }
    for (let i = 0; i < g.items.length && i < want; i++) out.push(g.items[i]);
  }
  return out;
}

/** The ``k`` first of ``items`` by name, as a stable sort would give them. */
function firstFew(items: readonly Reached[], k: number): Reached[] {
  const out: Reached[] = [];
  for (const x of items) {
    if (out.length === k && byReachedName(x, out[k - 1]) >= 0) continue;
    let lo = 0, hi = out.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (byReachedName(x, out[mid]) < 0) hi = mid; else lo = mid + 1;
    }
    out.splice(lo, 0, x);
    if (out.length > k) out.pop();
  }
  return out;
}

/** What depends on an object, for a summary: the objects one step downstream, and how many
 * there are in all (as reach() counts them), counted no further than ``cap`` beyond the
 * first step. No list is built or sorted, so it stays quick for objects half the catalog
 * depends on. */
export function dependents(catalog: Catalog, id: string, cap = 10000, maxDepth = 20): { direct: Entity[]; total: number; capped: boolean } {
  const down = flow(catalog).down;
  const seen = new Set<string>([id]);
  const direct: Entity[] = [];
  let total = 0;
  let frontier = [id];
  for (let d = 1; d <= maxDepth && frontier.length; d++) {
    const next: string[] = [];
    for (const n of frontier) {
      for (const e of down.get(n) ?? []) {
        if (seen.has(e.to)) continue;
        seen.add(e.to);
        next.push(e.to); // walked through even without an object, as reach() does
        const entity = catalog.byId.get(e.to);
        if (!entity) continue;
        total++;
        if (d === 1) direct.push(entity);
        else if (total - direct.length >= cap) return { direct, total, capped: true };
      }
    }
    frontier = next;
  }
  return { direct, total, capped: false };
}

function* reachUncached(catalog: Catalog, id: string, direction: "down" | "up", maxDepth: number): Generator<void, ReachGroups> {
  const f = flow(catalog);
  const map = direction === "down" ? f.down : f.up;
  const down = direction === "down";
  // Breadth first, so objects are met in order of depth; each is put in its (depth, type)
  // group as it is met; the names within a group are sorted when they are listed.
  const seen = new Set<string>([id]);
  let steps = 0;
  const groups: Map<string, Reached[]>[] = [];
  let frontier = [id];
  for (let d = 1; d <= maxDepth && frontier.length; d++) {
    const nextFrontier: string[] = [];
    const byType = new Map<string, Reached[]>();
    groups.push(byType);
    for (const n of frontier) {
      const via = n === id ? undefined : catalog.byId.get(n);
      if (++steps % WALK_STEP === 0) yield;
      for (const e of map.get(n) ?? []) {
        const m = down ? e.to : e.from;
        if (seen.has(m)) continue;
        seen.add(m);
        nextFrontier.push(m);
        const entity = catalog.byId.get(m);
        if (!entity) continue;
        let group = byType.get(entity.type);
        if (!group) byType.set(entity.type, (group = []));
        group.push({ entity, depth: d, via });
      }
    }
    frontier = nextFrontier;
  }
  const out: ReachGroup[] = [];
  let total = 0;
  for (let i = 0; i < groups.length; i++) {
    for (const type of [...groups[i].keys()].sort(reachOrder)) {
      const items = groups[i].get(type)!;
      total += items.length;
      out.push({ depth: i + 1, type: type as Entity["type"], items, sorted: items.length < 2 });
    }
  }
  return { total, groups: out };
}

const reachOrder = new Intl.Collator().compare;

export function upstreamOf(catalog: Catalog, id: string, maxDepth = 20): Entity[] {
  return finish(upstreamSteps(catalog, id, maxDepth));
}

/** upstreamOf a step at a time (useSliced). */
export function* upstreamSteps(catalog: Catalog, id: string, maxDepth = 20): Generator<void, Entity[]> {
  const up = yield* walkSteps(flow(catalog).up, id, maxDepth, (e) => e.from);
  return [...up.keys()].map((n) => catalog.byId.get(n)!).filter(Boolean);
}

export function hasLineage(catalog: Catalog, id: string): boolean {
  const f = flow(catalog);
  return Boolean(f.up.get(id)?.length || f.down.get(id)?.length);
}

/**
 * Is there an upstream object (within ``maxDepth`` hops) that satisfies ``test``?
 * Breadth-first and stops at the first match, so it does not build the whole
 * upstream set (which on large catalogs reaches much of the graph).
 */
export function anyUpstream(catalog: Catalog, id: string, maxDepth: number, test: (e: Entity) => boolean): boolean {
  const up = flow(catalog).up;
  const seen = new Set([id]);
  let frontier = [id];
  for (let d = 1; d <= maxDepth && frontier.length; d++) {
    const next: string[] = [];
    for (const n of frontier) {
      for (const e of up.get(n) ?? []) {
        if (seen.has(e.from)) continue;
        seen.add(e.from);
        const ent = catalog.byId.get(e.from);
        if (ent && test(ent)) return true;
        next.push(e.from);
      }
    }
    frontier = next;
  }
  return false;
}

/** Relationships in which the first object relies on the second without data flowing between
 * them: a role importing another role, a user holding a role, a search reading a field. Not
 * lineage, but the object is still in use: "Used by" counts them so it never says nothing
 * depends on a role that users hold or a field that searches read. */
const RELIES: EdgeType[] = ["inherits", "memberOf", "readsField"];

/** The objects that rely on an object through RELIES relationships, by relationship. */
export function reliers(catalog: Catalog, id: string): { type: EdgeType; entity: Entity }[] {
  const seen = new Set<string>();
  const out: { type: EdgeType; entity: Entity }[] = [];
  for (const e of catalog.edgesTo(id)) {
    if (!RELIES.includes(e.type) || e.from === id || seen.has(e.from)) continue;
    const entity = catalog.byId.get(e.from);
    if (!entity) continue;
    seen.add(e.from);
    out.push({ type: e.type, entity });
  }
  return out;
}
