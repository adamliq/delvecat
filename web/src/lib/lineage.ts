import type { EdgeType, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { finish } from "./sliced";
import { triggerDependency } from "./edgeSemantics";

/**
 * Lineage follows data flow. "feeds" and "writes" point downstream already;
 * "reads", "uses" and "mapsTo" point from the consumer to its source, so they
 * are reversed. Structural edges (contains, memberOf, grantsAccess, ...) are not
 * lineage, and neither is "triggers": a detection starting an alert action, or a SOAR
 * label starting a playbook, passes control, not data the other object depends on (see
 * edgeSemantics: an alert action is "relied on" by what triggers it, below).
 */
const FLOW: Partial<Record<EdgeType, "forward" | "reverse">> = {
  feeds: "forward",
  writes: "forward",
  accelerates: "forward",
  deploys: "forward",
  reads: "reverse",
  uses: "reverse",
  mapsTo: "reverse",
  drillsInto: "reverse",
};

/** A relationship stored from the consumer to its source (reads, uses...): a flow edge of
 * this type runs the other way round to the relationship. */
export const isReversed = (type: string): boolean => FLOW[type as EdgeType] === "reverse";

/** 1 when a relationship of this type is stored the way data flows, -1 when the other way
 * round, 0 when it is not a flow at all. */
export const flowDirection = (type: string): 1 | -1 | 0 => (FLOW[type as EdgeType] === "forward" ? 1 : FLOW[type as EdgeType] === "reverse" ? -1 : 0);

export interface FlowEdge {
  from: string; // upstream
  to: string; // downstream
  type: EdgeType;
}

/**
 * One direction of the flow index: for each object, the relationships data flows along
 * from it (``down``) or into it (``up``), as positions in the catalog's relationship store
 * (two arrays, not a list of objects per object: at 3 million relationships the lists took
 * about 110 MB).
 */
export class FlowSide {
  constructor(
    private readonly catalog: Catalog,
    private readonly start: Int32Array,
    private readonly pos: Int32Array,
    /** Per relationship type: 1 if stored the way data flows, -1 if the other way round. */
    private readonly dir: Int8Array,
    private readonly downward: boolean,
  ) {}

  /** The flow edges of an object this way (made when asked for), or undefined for none. */
  get(id: string): FlowEdge[] | undefined {
    const n = this.catalog.numberOf(id);
    if (n === undefined || this.start[n] === this.start[n + 1]) return undefined;
    const { ids, from, to, typeOf, typeNames } = this.catalog.edges;
    const out: FlowEdge[] = [];
    for (let j = this.start[n]; j < this.start[n + 1]; j++) {
      const p = this.pos[j];
      const fwd = this.dir[typeOf[p]] > 0;
      out.push({ from: ids[fwd ? from[p] : to[p]], to: ids[fwd ? to[p] : from[p]], type: typeNames[typeOf[p]] });
    }
    return out;
  }

  /** How many flow edges an object has this way. */
  count(id: string): number {
    const n = this.catalog.numberOf(id);
    return n === undefined ? 0 : this.start[n + 1] - this.start[n];
  }

  /** The object at the other end of each of an object's flow edges this way (downstream for
   * ``down``, upstream for ``up``), by number, in order: no objects made. */
  eachNumber(n: number, f: (other: number) => void): void {
    const { from, to, typeOf } = this.catalog.edges;
    for (let j = this.start[n]; j < this.start[n + 1]; j++) {
      const p = this.pos[j];
      const fwd = this.dir[typeOf[p]] > 0;
      f((fwd === this.downward) ? to[p] : from[p]);
    }
  }

  /** eachNumber by id, giving the other end's id. */
  each(id: string, f: (other: string) => void): void {
    const n = this.catalog.numberOf(id);
    if (n === undefined) return;
    const { ids, from, to, typeOf } = this.catalog.edges;
    for (let j = this.start[n]; j < this.start[n + 1]; j++) {
      const p = this.pos[j];
      f(ids[(this.dir[typeOf[p]] > 0) === this.downward ? to[p] : from[p]]);
    }
  }
}

export interface Flow {
  down: FlowSide;
  up: FlowSide;
}

const cache = new WeakMap<Catalog, Flow>();

/** Builds the flow index, yielding every 200,000 relationships (flowLater pauses there). */
function* buildFlow(catalog: Catalog): Generator<void, Flow> {
  const { from, to, typeOf, typeNames, ids, length } = catalog.edges;
  const dir = Int8Array.from(typeNames, (t) => (FLOW[t] === "forward" ? 1 : FLOW[t] === "reverse" ? -1 : 0));
  const n = ids.length;
  const downStart = new Int32Array(n + 1), upStart = new Int32Array(n + 1);
  const STEP = 200_000;
  let flows = 0;
  for (let p = 0; p < length; p++) {
    if (p % STEP === STEP - 1) yield;
    const d = dir[typeOf[p]];
    if (!d || from[p] === to[p]) continue;
    const u = d > 0 ? from[p] : to[p], w = d > 0 ? to[p] : from[p];
    downStart[u + 1]++;
    upStart[w + 1]++;
    flows++;
  }
  for (let i = 0; i < n; i++) {
    downStart[i + 1] += downStart[i];
    upStart[i + 1] += upStart[i];
  }
  const downPos = new Int32Array(flows), upPos = new Int32Array(flows);
  const dk = downStart.slice(0, n), uk = upStart.slice(0, n);
  for (let p = 0; p < length; p++) {
    if (p % STEP === STEP - 1) yield;
    const d = dir[typeOf[p]];
    if (!d || from[p] === to[p]) continue;
    const u = d > 0 ? from[p] : to[p], w = d > 0 ? to[p] : from[p];
    downPos[dk[u]++] = p; // in relationship order
    upPos[uk[w]++] = p;
  }
  return { down: new FlowSide(catalog, downStart, downPos, dir, true), up: new FlowSide(catalog, upStart, upPos, dir, false) };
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

/** Whether a walk may take the step from ``from`` to ``to`` (undefined: every step). */
type Allow = ((from: string, to: string) => boolean) | undefined;

/** The objects of one type an object reads (``reads``) or feeds (``feeds``), by id. */
function linked(catalog: Catalog, id: string, type: "reads" | "feeds", to: string): Set<string> {
  const out = new Set<string>();
  catalog.eachEdgeOfType(id, true, type, (_e, other) => {
    if (other?.type === to) out.add(other.id);
  });
  return out;
}

const meets = (a: Set<string>, b: Set<string>) => [...a].some((x) => b.has(x));

/** The sourcetypes, by name, of the data an object puts into an index: a sourcetype itself;
 * an input, those it sets, else those its sources were seen with; a source, those it was
 * seen with (the build's streams part) and those of the inputs that read it; a host, those
 * it was seen sending. Empty when not known. */
function sourcetypesFed(catalog: Catalog, id: string): Set<string> {
  const e = catalog.byId.get(id);
  if (!e) return new Set();
  if (e.type === "sourcetype") return new Set([e.name]);
  const names = (ids: Set<string>) => new Set([...ids].map((n) => catalog.byId.get(n)?.name ?? n));
  const out = names(linked(catalog, id, "feeds", "sourcetype"));
  if (e.type === "source") {
    const seen = (e.properties?.observed as { sourcetypes?: unknown } | undefined)?.sourcetypes;
    if (Array.isArray(seen)) seen.forEach((t) => out.add(String(t)));
    catalog.eachEdgeOfType(id, false, "feeds", (_x, other) => {
      if (other?.type === "input") names(linked(catalog, other.id, "feeds", "sourcetype")).forEach((t) => out.add(t));
    });
  } else if (e.type === "input" && !out.size) {
    linked(catalog, id, "feeds", "source").forEach((s) => sourcetypesFed(catalog, s).forEach((t) => out.add(t)));
  }
  return out;
}

/** The sources (by id) of the data an object puts into an index: a source itself, the files
 * an input reads. Empty when not known. */
function sourcesFed(catalog: Catalog, id: string): Set<string> {
  const e = catalog.byId.get(id);
  if (e?.type === "source") return new Set([id]);
  return e?.type === "input" ? linked(catalog, id, "feeds", "source") : new Set();
}

/** The sourcetypes (by name) and sources (by id) a search or other object reads. One that
 * names sources but no sourcetype reads the sourcetypes those sources carry. */
function readsOf(catalog: Catalog, id: string): { sourcetypes: Set<string>; sources: Set<string> } {
  const st = linked(catalog, id, "reads", "sourcetype");
  const sources = linked(catalog, id, "reads", "source");
  const sourcetypes = new Set([...st].map((n) => catalog.byId.get(n)?.name ?? n));
  if (!sourcetypes.size) {
    const fed = [...sources].map((s) => sourcetypesFed(catalog, s));
    // Only when every source's sourcetypes are known (else one of them could be any).
    if (fed.length && fed.every((f) => f.size)) fed.forEach((f) => f.forEach((t) => sourcetypes.add(t)));
  }
  return { sourcetypes, sources };
}

/** Whether data of these sourcetypes and sources can be what a reader reads: each side
 * known on both ends must share one. */
const fits = (fedSt: Set<string>, fedSrc: Set<string>, r: { sourcetypes: Set<string>; sources: Set<string> }) =>
  (!fedSt.size || !r.sourcetypes.size || meets(fedSt, r.sourcetypes)) &&
  (!fedSrc.size || !r.sources.size || meets(fedSrc, r.sources));

/**
 * Narrowing by stream: an index holds the events of many sourcetypes, sources and hosts, so
 * lineage through it is wider than the data that actually flows. Downstream from an object
 * whose data is known (an input, a source, a host, a sourcetype), a step from an index to a
 * search that reads only other sourcetypes or only other sources is not taken; through a
 * host, only the start's own sourcetypes and indexes are followed. Upstream from a search
 * that reads known sourcetypes or sources, a step from an index (or a host) up to an object
 * whose data is other sourcetypes or other sources only is not taken. What is not known is
 * kept.
 */
export function narrowing(catalog: Catalog, id: string, direction: "down" | "up"): Allow {
  const start = catalog.byId.get(id);
  if (!start) return undefined;
  const typeOf = (n: string) => catalog.byId.get(n)?.type;
  if (direction === "down") {
    const fedSt = sourcetypesFed(catalog, id);
    const fedSrc = sourcesFed(catalog, id);
    if (!fedSt.size && !fedSrc.size) return undefined;
    // The indexes the start writes to itself (an input), for the step on from its host.
    const indexes = linked(catalog, id, "feeds", "index");
    return (from, to) => {
      const other = catalog.byId.get(to);
      // Through a host (an input feeds its host), not on to the host's other sourcetypes,
      // nor to indexes the input does not write to.
      if (other?.type === "sourcetype") return !fedSt.size || fedSt.has(other.name);
      if (other?.type === "index" && indexes.size && typeOf(from) === "host") return indexes.has(to);
      if (typeOf(from) !== "index") return true;
      return fits(fedSt, fedSrc, readsOf(catalog, to));
    };
  }
  const read = readsOf(catalog, id);
  if (!read.sourcetypes.size && !read.sources.size) return undefined;
  return (from, to) => {
    const f = typeOf(from);
    if (f !== "index" && f !== "host") return true;
    return fits(sourcetypesFed(catalog, to), sourcesFed(catalog, to), read);
  };
}

function walk(side: FlowSide, start: string, depth: number, allow?: Allow) {
  return finish(walkSteps(side, start, depth, allow));
}

/** Objects visited between the points a walk may pause at (runSliced). */
const WALK_STEP = 2000;

/** The objects within ``depth`` steps along ``side`` (downstream or upstream), by id, with
 * their distance. */
function* walkSteps(side: FlowSide, start: string, depth: number, allow?: Allow): Generator<void, Map<string, number>> {
  const level = new Map<string, number>([[start, 0]]);
  let frontier = [start];
  let steps = 0;
  for (let d = 1; d <= depth && frontier.length; d++) {
    const nextFrontier: string[] = [];
    for (const id of frontier) {
      if (++steps % WALK_STEP === 0) yield;
      side.each(id, (n) => {
        if (!level.has(n) && (!allow || allow(id, n))) {
          level.set(n, d);
          nextFrontier.push(n);
        }
      });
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
  const upstream = walk(f.up, id, up, narrowing(catalog, id, "up"));
  const downstream = walk(f.down, id, down, narrowing(catalog, id, "down"));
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

  const edgeOf = (side: FlowSide, levelsAt: Map<string, number>, depth: number) =>
    [...levelsAt.entries()].some(([n, d]) => {
      if (d !== depth) return false;
      let more = false;
      side.each(n, (o) => { if (!levels.has(o)) more = true; });
      return more;
    });
  return {
    nodes,
    edges,
    hasMoreUp: edgeOf(f.up, upstream, up),
    hasMoreDown: edgeOf(f.down, downstream, down),
  };
}

/** Everything downstream of an entity (what could break if it changes). */
export function impact(catalog: Catalog, id: string, maxDepth = 20): Entity[] {
  const down = walk(flow(catalog).down, id, maxDepth, narrowing(catalog, id, "down"));
  return [...down.keys()].map((n) => catalog.byId.get(n)!).filter(Boolean);
}

/** Downstream objects with how far they are and, when reached through another search (an
 * incident rule reading this one's risk events, say), the first such search on the way. */
export function impactThrough(catalog: Catalog, id: string, maxDepth = 20): { entity: Entity; depth: number; through?: Entity }[] {
  const side = flow(catalog).down;
  const allow = narrowing(catalog, id, "down");
  const seen = new Map<string, { depth: number; through?: Entity }>([[id, { depth: 0 }]]);
  let frontier = [id];
  for (let d = 1; d <= maxDepth && frontier.length; d++) {
    const next: string[] = [];
    for (const from of frontier) {
      const at = seen.get(from)!;
      const fromEnt = from === id ? undefined : catalog.byId.get(from);
      const through = at.through ?? (fromEnt && (fromEnt.type === "correlationSearch" || fromEnt.type === "savedSearch") ? fromEnt : undefined);
      side.each(from, (n) => {
        if (seen.has(n) || (allow && !allow(from, n))) return;
        seen.set(n, { depth: d, ...(through ? { through } : {}) });
        next.push(n);
      });
    }
    frontier = next;
  }
  seen.delete(id);
  return [...seen].flatMap(([n, v]) => { const e = catalog.byId.get(n); return e ? [{ entity: e, ...v }] : []; });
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
 * hops, then type, then name. The list is shared with later callers: do not change it.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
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
      let stop = false;
      down.each(n, (to) => {
        if (stop || seen.has(to)) return;
        seen.add(to);
        next.push(to); // walked through even without an object, as reach() does
        const entity = catalog.byId.get(to);
        if (!entity) return;
        total++;
        if (d === 1) direct.push(entity);
        else if (total - direct.length >= cap) stop = true;
      });
      if (stop) return { direct, total, capped: true };
    }
    frontier = next;
  }
  return { direct, total, capped: false };
}

function* reachUncached(catalog: Catalog, id: string, direction: "down" | "up", maxDepth: number): Generator<void, ReachGroups> {
  const f = flow(catalog);
  const side = direction === "down" ? f.down : f.up;
  const allow = narrowing(catalog, id, direction);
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
      side.each(n, (m) => {
        if (seen.has(m) || (allow && !allow(n, m))) return;
        seen.add(m);
        nextFrontier.push(m);
        const entity = catalog.byId.get(m);
        if (!entity) return;
        let group = byType.get(entity.type);
        if (!group) byType.set(entity.type, (group = []));
        group.push({ entity, depth: d, via });
      });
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

/** @internal Exported for its tests: production code does not call it (knip --production). */
export function upstreamOf(catalog: Catalog, id: string, maxDepth = 20): Entity[] {
  return finish(upstreamSteps(catalog, id, maxDepth));
}

/** upstreamOf a step at a time (useSliced). */
export function* upstreamSteps(catalog: Catalog, id: string, maxDepth = 20): Generator<void, Entity[]> {
  const up = yield* walkSteps(flow(catalog).up, id, maxDepth, narrowing(catalog, id, "up"));
  return [...up.keys()].map((n) => catalog.byId.get(n)!).filter(Boolean);
}

/** @internal Exported for its tests: production code does not call it (knip --production). */
export function hasLineage(catalog: Catalog, id: string): boolean {
  const f = flow(catalog);
  return Boolean(f.up.count(id) || f.down.count(id));
}

/**
 * Is there an upstream object (within ``maxDepth`` hops) that satisfies ``test``?
 * Breadth-first and stops at the first match, so it does not build the whole
 * upstream set (which on large catalogs reaches much of the graph).
 */
/** Is there an object upstream (within ``maxDepth`` links) the test accepts? A test answering
 * "stop" ends the walk on that branch: nothing behind that object counts. */
export function anyUpstream(catalog: Catalog, id: string, maxDepth: number, test: (e: Entity) => boolean | "stop"): boolean {
  const up = flow(catalog).up;
  const seen = new Set([id]);
  let frontier = [id];
  for (let d = 1; d <= maxDepth && frontier.length; d++) {
    const next: string[] = [];
    for (const n of frontier) {
      let found = false;
      up.each(n, (from) => {
        if (found || seen.has(from)) return;
        seen.add(from);
        const ent = catalog.byId.get(from);
        const t = ent ? test(ent) : false;
        if (t === true) found = true;
        else if (t !== "stop") next.push(from);
      });
      if (found) return true;
    }
    frontier = next;
  }
  return false;
}

/** Relationships in which the first object relies on the second without data flowing between
 * them: a role importing another role, a user holding a role, a search reading a field. Not
 * lineage, but the object is still in use: "Used by" counts them so it never says nothing
 * depends on a role that users hold or a field that searches read. */
const RELIES: EdgeType[] = ["inherits", "memberOf", "readsField", "triggers"];

/** The objects that rely on an object through RELIES relationships, by relationship. A
 * detection relies on the alert action it triggers; nothing relies on what a trigger hands
 * off to (a SOAR label or playbook). */
export function reliers(catalog: Catalog, id: string): { type: EdgeType; entity: Entity }[] {
  const seen = new Set<string>();
  const out: { type: EdgeType; entity: Entity }[] = [];
  const self = catalog.byId.get(id);
  for (const type of RELIES) {
    if (type === "triggers" && (!self || triggerDependency(self) === "none")) continue;
    catalog.eachEdgeOfType(id, false, type, (e, entity) => {
      if (!entity || e.from === id || seen.has(e.from)) return;
      seen.add(e.from);
      out.push({ type, entity });
    });
  }
  return out;
}
