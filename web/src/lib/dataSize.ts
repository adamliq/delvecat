/**
 * The data size explorer: how much data each stack, index and sourcetype holds or takes in,
 * by one measure at a time, laid out as a treemap to zoom into. Built from what the build
 * already counts (index sizes and caps, license use, events a day); nothing new is collected.
 *
 * A sourcetype's size in an index is an estimate: the index's size split by the sourcetype's
 * share of the index's events (its own count there).
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { dataFlow, type FlowIndex } from "./dataFlow";
import type { DailySeries } from "./health";

export type Measure = "disk" | "licence" | "daily" | "stored";

export const MEASURES: { id: Measure; label: string; about: string }[] = [
  { id: "disk", label: "Disk size", about: "Size of the index on disk now (currentDBSizeMB)." },
  { id: "licence", label: "License a day", about: "Average license use a day, from the license usage log." },
  { id: "daily", label: "Events a day", about: "Average events a day over the last week." },
  { id: "stored", label: "Events stored", about: "Events held in the index now (totalEventCount)." },
];

export interface SizeNode {
  id: string;
  name: string;
  kind: "root" | "stack" | "index" | "sourcetype" | "other";
  value: number;
  children?: SizeNode[];
  entity?: Entity;
  /** The index a sourcetype (or the index itself) is in: its cap and how full it is. */
  index?: IndexFacts;
  /** The value is split from its index by share of events. */
  estimated?: boolean;
  /** For "other": how many smaller items it holds. */
  count?: number;
  /** Events a day, by day (an index's own; a sourcetype's part of its index's; summed above). */
  series?: DailySeries;
  /** Nobody reads the index (no search, dashboard, data model or other reader found). */
  unread?: boolean;
  /** The same index seen from another stack that searches the same indexer cluster: totals
   * count each shared key once. */
  shared?: string;
}

export interface IndexFacts {
  diskMB?: number;
  capMB?: number;
  /** Disk size over the size cap, 0 to 1 (more when over). */
  full?: number;
  retentionDays?: number;
  licenceMBPerDay?: number;
  perDay: number;
  stored?: number;
  /** Days of data on disk: the earliest event to the latest. */
  spanDays?: number;
  /** At the disk growth so far (size over days held), days until the cap: an estimate. */
  fullInDays?: number;
  internal: boolean;
}

const observed = (e: Entity) => ((e.properties as Record<string, unknown> | undefined)?.observed ?? {}) as Record<string, unknown>;
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);

export function indexFacts(fi: FlowIndex): IndexFacts {
  const p = (fi.index.properties ?? {}) as Record<string, unknown>;
  const o = observed(fi.index);
  const diskMB = num(o.currentDBSizeMB);
  const capMB = num(p.maxTotalDataSizeMB) || undefined;
  const t0 = isoTime(o.earliestEvent);
  const t1 = isoTime(o.latestEvent);
  const spanDays = Number.isFinite(t0) && Number.isFinite(t1) && t1 > t0 ? (t1 - t0) / 86400000 : undefined;
  const retentionDays = num(p.frozenTimePeriodInSecs) !== undefined ? num(p.frozenTimePeriodInSecs)! / 86400 : undefined;
  let fullInDays: number | undefined;
  // Only once a day or more is held, and while data is not yet ageing out (then it is steady).
  if (diskMB && capMB && spanDays && spanDays >= 1 && (!retentionDays || spanDays < retentionDays * 0.9)) {
    fullInDays = Math.max(0, (capMB - diskMB) / (diskMB / spanDays));
  }
  return {
    diskMB, capMB, full: diskMB !== undefined && capMB ? diskMB / capMB : undefined, retentionDays,
    licenceMBPerDay: num(o.licenseMBPerDay), perDay: fi.perDay, stored: num(o.totalEventCount), spanDays, fullInDays,
    internal: fi.internal,
  };
}

/** Milliseconds of an ISO time as Splunk writes it ("2026-11-06T01:50:20+0000", or with "Z"
 * or "+00:00"), read by hand: tens of thousands of indexes are read at once. */
export function isoTime(v: unknown): number {
  if (typeof v !== "string" || v.length < 19 || v[10] !== "T") return typeof v === "string" ? Date.parse(v) : NaN;
  const n = (a: number, b: number) => +v.slice(a, b);
  let t = Date.UTC(n(0, 4), n(5, 7) - 1, n(8, 10), n(11, 13), n(14, 16), n(17, 19));
  const z = v.search(/[Z+-]\d?\d?:?\d?\d?$/);
  if (z > 18 && v[z] !== "Z") {
    const off = v.slice(z + 1).replace(":", "");
    const mins = +off.slice(0, 2) * 60 + +off.slice(2, 4);
    t -= (v[z] === "-" ? -1 : 1) * mins * 60000;
  }
  return t;
}

function measureOf(f: IndexFacts, m: Measure): number {
  const v = m === "disk" ? f.diskMB : m === "licence" ? f.licenceMBPerDay : m === "daily" ? f.perDay : f.stored;
  return v && v > 0 ? v : 0;
}

/** A node whose daily series and parts are worked out when first asked for: most are never
 * drawn, and a tree of tens of thousands of indexes is built at once. */
class Node implements SizeNode {
  id: string; name: string; kind: SizeNode["kind"]; value: number;
  entity?: Entity; index?: IndexFacts; estimated?: boolean; count?: number; unread?: boolean; shared?: string;
  private s?: DailySeries | null;
  private c?: SizeNode[] | null;
  constructor(init: Omit<SizeNode, "series" | "children">, private makeSeries?: () => DailySeries | undefined, private makeChildren?: () => SizeNode[] | undefined) {
    this.id = init.id; this.name = init.name; this.kind = init.kind; this.value = init.value;
    this.entity = init.entity; this.index = init.index; this.estimated = init.estimated; this.count = init.count; this.unread = init.unread; this.shared = init.shared;
  }
  get series(): DailySeries | undefined {
    if (this.s === undefined) this.s = this.makeSeries?.() ?? null;
    return this.s ?? undefined;
  }
  set series(v: DailySeries | undefined) { this.s = v ?? null; }
  get children(): SizeNode[] | undefined {
    if (this.c === undefined) this.c = this.makeChildren?.() ?? null;
    return this.c ?? undefined;
  }
  set children(v: SizeNode[] | undefined) { this.c = v ?? null; }
}

/** The size tree: stacks (when more than one), their indexes, and each index's sourcetypes. */
const trees = new WeakMap<object, Map<string, SizeNode>>();
export function sizeTree(catalog: Catalog, m: Measure, opts: { internal?: boolean; flows?: FlowIndex[]; keepEmpty?: boolean } = {}): SizeNode {
  const flows = opts.flows ?? dataFlow(catalog).indexes;
  // The same tree for the same question: a render done twice, or a measure picked again.
  let cache = trees.get(flows);
  if (!cache) trees.set(flows, (cache = new Map()));
  const key = `${m}|${opts.internal ? 1 : 0}|${opts.keepEmpty ? 1 : 0}`;
  let tree = cache.get(key);
  if (!tree) cache.set(key, (tree = buildTree(catalog, flows, m, opts)));
  return tree;
}

/** The indexer clusters each stack searches, by its search peers' cluster labels. Two stacks
 * that search the same cluster see the same indexes on it. */
export function clustersByStack(catalog: Catalog): Map<string, string> {
  const labels = new Map<string, Set<string>>();
  for (const s of catalog.ofType("splunkServer")) {
    const label = (s.properties as Record<string, unknown> | undefined)?.clusterLabel;
    if (typeof label !== "string" || !label) continue;
    const set = labels.get(s.instance) ?? new Set<string>();
    set.add(label);
    labels.set(s.instance, set);
  }
  return new Map([...labels].map(([i, set]) => [i, [...set].sort().join("+")]));
}

function buildTree(catalog: Catalog, flows: FlowIndex[], m: Measure, opts: { internal?: boolean; keepEmpty?: boolean }): SizeNode {
  const byStack = new Map<string, SizeNode[]>();
  const clusters = clustersByStack(catalog);
  // An index of the same name on stacks searching the same cluster: one index, seen twice.
  const sharedBy = new Map<string, number>();
  const keyOf = (fi: FlowIndex) => { const c = clusters.get(fi.index.instance); return c ? `${c}|${fi.index.name}` : undefined; };
  for (const fi of flows) { const k = keyOf(fi); if (k) sharedBy.set(k, (sharedBy.get(k) ?? 0) + 1); }
  for (const fi of flows) {
    const f = factsOf(fi);
    if (f.internal && !opts.internal) continue;
    const value = measureOf(f, m);
    if (!value && !opts.keepEmpty) continue;
    const unread = fi.problems.includes("unread");
    // Sourcetypes by their share of the index's events, when first opened or drawn.
    const parts = (): SizeNode[] | undefined => {
      let total = 0;
      for (const s of fi.sourcetypes) total += s.perDay;
      if (!(total > 0)) return undefined;
      const children: SizeNode[] = [];
      for (const s of fi.sourcetypes) {
        if (!(s.perDay > 0)) continue;
        const share = s.perDay / total;
        children.push(new Node({
          id: `${fi.index.id}>${s.st.id}`, name: s.st.name, kind: "sourcetype", value: value * share,
          entity: s.st, index: f, estimated: m !== "daily", unread,
        }, () => (fi.series ? { start: fi.series.start, counts: fi.series.counts.map((c) => Math.round(c * share)) } : undefined)));
      }
      if (children.length > 1 || (children.length === 1 && children[0].name !== fi.index.name)) return children.sort((a, b) => b.value - a.value);
      return undefined;
    };
    const k = keyOf(fi);
    const shared = k && (sharedBy.get(k) ?? 0) > 1 ? k : undefined;
    const node = new Node({ id: fi.index.id, name: fi.index.name, kind: "index", value, entity: fi.index, index: f, unread, shared }, () => fi.series ?? undefined, parts);
    let list = byStack.get(fi.index.instance);
    if (!list) byStack.set(fi.index.instance, (list = []));
    list.push(node);
  }
  const names = new Map(catalog.bundle.instances.map((i) => [i.id, i.name]));
  const stacks: SizeNode[] = [...byStack].map(([id, kids]) => {
    kids.sort((a, b) => b.value - a.value);
    let value = 0;
    for (const k of kids) value += k.value;
    return new Node({ id: `stack:${id}`, name: names.get(id) ?? id, kind: "stack", value }, () => sumSeries(kids.map((k) => k.series)), () => kids);
  });
  stacks.sort((a, b) => b.value - a.value);
  const top = stacks.length === 1 ? stacks[0].children! : stacks;
  return new Node({ id: "root", name: "Everything", kind: "root", value: top.reduce((t, k) => t + k.value, 0) }, () => sumSeries(top.map((k) => k.series)), () => top);
}

/** Index facts, worked out once per index. */
const facts = new WeakMap<FlowIndex, IndexFacts>();
function factsOf(fi: FlowIndex): IndexFacts {
  let f = facts.get(fi);
  if (!f) facts.set(fi, (f = indexFacts(fi)));
  return f;
}

/** The largest `max` children, the rest as one "other" node. */
export function topWithOther(nodes: SizeNode[], max: number, parentId: string): SizeNode[] {
  max = Math.max(2, max); // so the "smaller" node always holds fewer than its parent
  if (nodes.length <= max) return nodes;
  const rest = nodes.slice(max - 1);
  let value = 0;
  for (const n of rest) value += n.value;
  return [...nodes.slice(0, max - 1), new Node({
    id: `${parentId}>other`, name: `${rest.length.toLocaleString()} smaller`, kind: "other", count: rest.length, value,
  }, () => sumSeries(rest.map((n) => n.series)), () => rest)];
}

/** The children as drawn: the largest, the rest as one "smaller" node. The same objects each
 * time, so drawing and finding a node do not redo the work. */
export const TILE_MAX = 40;
const partsCache = new WeakMap<SizeNode, Map<number, SizeNode[]>>();
export function partsOf(n: SizeNode, max = TILE_MAX): SizeNode[] {
  let m = partsCache.get(n);
  if (!m) partsCache.set(n, (m = new Map()));
  let parts = m.get(max);
  if (!parts) m.set(max, (parts = topWithOther(n.children ?? [], max, n.id)));
  return parts;
}

/** Each stack and index of a tree by id, and its parent (sourcetypes are found through their
 * index, so the index does not make every sourcetype). */
const treeIndexes = new WeakMap<SizeNode, { byId: Map<string, SizeNode>; up: Map<SizeNode, SizeNode> }>();
function treeIndex(root: SizeNode) {
  let t = treeIndexes.get(root);
  if (!t) {
    t = { byId: new Map(), up: new Map() };
    const stack = [root];
    while (stack.length) {
      const n = stack.pop()!;
      t.byId.set(n.id, n);
      if (n.kind === "index") continue;
      for (const c of n.children ?? []) { t.up.set(c, n); stack.push(c); }
    }
    treeIndexes.set(root, t);
  }
  return t;
}

/** Every stack, index and sourcetype of a tree with its name in lower case and what holds
 * it, for finding by name (made on the first search). */
const nameLists = new WeakMap<SizeNode, { l: string; n: SizeNode; parent?: SizeNode }[]>();
function nameList(root: SizeNode) {
  let list = nameLists.get(root);
  if (!list) {
    list = [];
    for (const n of treeIndex(root).byId.values()) {
      if (n.kind === "root") continue;
      list.push({ l: lowerName(n), n });
      if (n.kind === "index") for (const c of n.children ?? []) list.push({ l: lowerName(c), n: c, parent: n });
    }
    nameLists.set(root, list);
  }
  return list;
}

/** A node's name in lower case, for matching (worked out once). */
const lowers = new WeakMap<SizeNode, string>();
export function lowerName(n: SizeNode): string {
  let l = lowers.get(n);
  if (l === undefined) lowers.set(n, (l = n.name.toLowerCase()));
  return l;
}

/** Makes the list of names ahead of the first search (in idle time). */
export const warmNames = (root: SizeNode) => { nameList(root); };

/** Ids of the nodes whose name contains `q` (lower case) and of every node above them: one
 * pass over the names, then up from each match. */
export function matchesIn(root: SizeNode, q: string): Set<string> {
  const { up } = treeIndex(root);
  const out = new Set<string>();
  for (const { l, n, parent } of nameList(root)) {
    if (!l.includes(q)) continue;
    out.add(n.id);
    let cur: SizeNode | undefined = parent ?? up.get(n);
    while (cur && !out.has(cur.id)) { out.add(cur.id); cur = up.get(cur); }
  }
  return out;
}

/** Nodes whose name contains `q` (lower case): exact names first, then stacks, indexes and
 * sourcetypes, the largest first. Keeps only the best `limit`, without sorting every match. */
export function findInTree(root: SizeNode, q: string, limit = 8): SizeNode[] {
  const rank = (n: SizeNode, l: string) => (l === q ? 0 : n.kind === "stack" ? 1 : n.kind === "index" ? 2 : 3);
  const best: { n: SizeNode; r: number }[] = [];
  const worse = (a: { n: SizeNode; r: number }, b: { n: SizeNode; r: number }) => a.r > b.r || (a.r === b.r && a.n.value < b.n.value);
  for (const { l, n } of nameList(root)) {
    if (!l.includes(q)) continue;
    const item = { n, r: rank(n, l) };
    if (best.length === limit && !worse(best[best.length - 1], item)) continue;
    let i = best.length;
    while (i > 0 && worse(best[i - 1], item)) i--;
    best.splice(i, 0, item);
    if (best.length > limit) best.pop();
  }
  return best.map((b) => b.n);
}

/** The path from the root to a node, through the parts as drawn (so "smaller" can be opened). */
export function findNode(root: SizeNode, id: string, max = TILE_MAX): SizeNode[] | undefined {
  if (id.endsWith(">other")) {
    const holder = findNode(root, id.slice(0, -">other".length), max);
    const o = holder && partsOf(holder[holder.length - 1], max).at(-1);
    return o && o.id === id ? [...holder, o] : undefined;
  }
  const { byId, up } = treeIndex(root);
  let cur = byId.get(id);
  let holder: SizeNode | undefined;
  if (!cur && id.includes(">")) {
    // A sourcetype: through its index.
    holder = byId.get(id.slice(0, id.indexOf(">")));
    cur = holder?.children?.find((c) => c.id === id);
  }
  if (!cur) return undefined;
  const path = [cur];
  while (cur !== root) {
    const parent: SizeNode | undefined = cur.kind === "sourcetype" ? holder : up.get(cur);
    if (!parent) return undefined;
    // Through the "smaller" nodes between the parent and this one, as drawn.
    const chain: SizeNode[] = [];
    let parts = partsOf(parent, max);
    while (!parts.includes(cur)) {
      const o = parts[parts.length - 1];
      if (o?.kind !== "other") return undefined;
      chain.push(o);
      parts = partsOf(o, max);
    }
    path.unshift(parent, ...chain);
    cur = parent;
  }
  return path;
}

export interface Tile { node: SizeNode; x: number; y: number; w: number; h: number }

/** Squarified treemap (Bruls, Huizing, van Wijk): rows of tiles as close to square as fits. */
export function squarify(nodes: SizeNode[], x: number, y: number, w: number, h: number): Tile[] {
  const items = nodes.filter((n) => n.value > 0).sort((a, b) => b.value - a.value);
  const total = items.reduce((t, n) => t + n.value, 0);
  const out: Tile[] = [];
  if (!total || w <= 0 || h <= 0) return out;
  const scale = (w * h) / total;
  let rect = { x, y, w, h };
  let row: { node: SizeNode; area: number }[] = [];
  const worst = (r: { area: number }[], side: number) => {
    const s = r.reduce((t, i) => t + i.area, 0);
    const max = Math.max(...r.map((i) => i.area)), min = Math.min(...r.map((i) => i.area));
    return Math.max((side * side * max) / (s * s), (s * s) / (side * side * min));
  };
  const layRow = () => {
    const s = row.reduce((t, i) => t + i.area, 0);
    if (rect.w >= rect.h) {
      const cw = s / rect.h;
      let cy = rect.y;
      for (const i of row) { const ch = i.area / cw; out.push({ node: i.node, x: rect.x, y: cy, w: cw, h: ch }); cy += ch; }
      rect = { x: rect.x + cw, y: rect.y, w: rect.w - cw, h: rect.h };
    } else {
      const ch = s / rect.w;
      let cx = rect.x;
      for (const i of row) { const cw = i.area / ch; out.push({ node: i.node, x: cx, y: rect.y, w: cw, h: ch }); cx += cw; }
      rect = { x: rect.x, y: rect.y + ch, w: rect.w, h: rect.h - ch };
    }
    row = [];
  };
  for (const node of items) {
    const area = node.value * scale;
    const side = Math.min(rect.w, rect.h);
    if (row.length && worst([...row, { area }], side) > worst(row, side)) layRow();
    row.push({ node, area });
  }
  if (row.length) layRow();
  return out;
}

/** How full, in five steps (0 to 4), or undefined when the index has no cap. */
export function fullStep(f: IndexFacts | undefined): number | undefined {
  if (f?.full === undefined) return undefined;
  return f.full >= 0.9 ? 4 : f.full >= 0.75 ? 3 : f.full >= 0.5 ? 2 : f.full >= 0.25 ? 1 : 0;
}
export const FULL_STEPS = ["under 25%", "25–50%", "50–75%", "75–90%", "90% or more"];

export function mbText(mb: number): string {
  // Nothing is nothing: the smallest unit below is a floor for small sizes, not for zero.
  if (!(mb > 0)) return "0 MB";
  // A unit switches up before its number reaches four digits: never "1020 KB".
  if (mb >= 1000 * 1024) return `${(mb / 1024 / 1024).toFixed(1)} TB`;
  if (mb >= 1000) return `${(mb / 1024).toFixed(1)} GB`;
  if (mb * 1024 >= 999.5) return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(mb * 1024))} KB`;
}

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
export function valueText(v: number, m: Measure): string {
  if (m === "disk") return mbText(v);
  if (m === "licence") return `${mbText(v)} a day`;
  // Events are whole: an average of 12.4 a day reads as 12.
  const whole = compact.format(v < 1000 ? Math.round(v) : v);
  if (m === "daily") return `${whole} event${whole === "1" ? "" : "s"} a day`;
  return `${whole} events`;
}

const DAY = 86400000;

/** Daily series added up, day by day (they may start on different days). */
export function sumSeries(list: (DailySeries | undefined)[]): DailySeries | undefined {
  let lo = Infinity, hi = -Infinity;
  const items: { at: number; counts: number[] }[] = [];
  for (const x of list) {
    if (!x || !x.counts.length) continue;
    const at = Math.round(Date.parse(`${x.start}T00:00:00Z`) / DAY);
    if (!Number.isFinite(at)) continue;
    items.push({ at, counts: x.counts });
    lo = Math.min(lo, at); hi = Math.max(hi, at + x.counts.length - 1);
  }
  if (!items.length) return undefined;
  const out = new Array<number>(hi - lo + 1).fill(0);
  for (const { at, counts } of items) for (let i = 0; i < counts.length; i++) out[at - lo + i] += counts[i];
  return { start: new Date(lo * DAY).toISOString().slice(0, 10), counts: out };
}

/** The parts' daily events, the largest `top` each as a series and the rest as one, on the
 * same days. */
export function stackedSeries(parts: SizeNode[], top = 5): { start: string; days: number; series: { id: string; name: string; counts: number[] }[] } | undefined {
  const withSeries = parts.filter((p) => p.series && p.kind !== "other");
  const others = parts.filter((p) => p.kind === "other" || !p.series);
  const all = sumSeries(parts.map((p) => p.series));
  if (!all || !withSeries.length) return undefined;
  const align = (s: DailySeries | undefined) => {
    const out = Array(all.counts.length).fill(0) as number[];
    if (s) { const off = Math.round((Date.parse(s.start) - Date.parse(all.start)) / DAY); s.counts.forEach((c, i) => { if (off + i >= 0 && off + i < out.length) out[off + i] += c; }); }
    return out;
  };
  const ranked = [...withSeries].sort((a, b) => b.series!.counts.reduce((t, c) => t + c, 0) - a.series!.counts.reduce((t, c) => t + c, 0));
  const shown = ranked.slice(0, top);
  const rest = [...ranked.slice(top), ...others];
  const series = shown.map((p) => ({ id: p.id, name: p.name, counts: align(p.series) }));
  const restSum = sumSeries(rest.map((p) => p.series));
  if (restSum && restSum.counts.some((c) => c > 0)) series.push({ id: "other", name: "Everything else", counts: align(restSum) });
  return { start: all.start, days: all.counts.length, series };
}

/** Every index under a node (an index node itself, or a stack's, or all). */
export function indexesUnder(n: SizeNode): SizeNode[] {
  if (n.kind === "index") return [n];
  if (n.kind === "sourcetype") return [];
  return (n.children ?? []).flatMap(indexesUnder);
}

export interface SizeSummary {
  diskMB: number; licenceMBPerDay: number; perDay: number; indexes: number;
  nearlyFull: SizeNode[]; unreadMB: number; unread: SizeNode[];
  /** Copies of indexes left out of the totals: the same index seen from another stack that
   * searches the same indexer cluster. */
  sharedCopies: number;
  /** Indexes whose size cap removes data before their retention would. */
  cutShort: { node: SizeNode; heldDays: number; retentionDays: number }[];
}

export function summarize(n: SizeNode): SizeSummary {
  // An index shared by stacks that search the same cluster is counted once (its largest copy).
  const once = new Map<string, SizeNode>();
  let sharedCopies = 0;
  for (const i of indexesUnder(n)) {
    const k = i.shared ?? i.id;
    const had = once.get(k);
    if (had) sharedCopies++;
    if (!had || (i.index?.diskMB ?? 0) > (had.index?.diskMB ?? 0)) once.set(k, i);
  }
  const ix = [...once.values()];
  const sum = (f: (x: IndexFacts) => number | undefined) => ix.reduce((t, i) => t + (f(i.index!) ?? 0), 0);
  const unread = ix.filter((i) => i.unread && (i.index!.diskMB ?? 0) > 0);
  const cutShort = ix.filter((i) => {
    const f = i.index!;
    return (f.full ?? 0) >= 0.9 && f.retentionDays && f.spanDays !== undefined && f.spanDays < f.retentionDays * 0.9;
  }).map((i) => ({ node: i, heldDays: i.index!.spanDays!, retentionDays: i.index!.retentionDays! }))
    .sort((a, b) => a.heldDays / a.retentionDays - b.heldDays / b.retentionDays);
  return {
    diskMB: sum((f) => f.diskMB), licenceMBPerDay: sum((f) => f.licenceMBPerDay), perDay: sum((f) => f.perDay), indexes: ix.length,
    nearlyFull: ix.filter((i) => (i.index!.full ?? 0) >= 0.9).sort((a, b) => b.index!.full! - a.index!.full!),
    unreadMB: unread.reduce((t, i) => t + (i.index!.diskMB ?? 0), 0), unread, cutShort, sharedCopies,
  };
}
