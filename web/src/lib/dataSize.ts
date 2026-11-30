/**
 * The data size explorer: how much data each stack, index and sourcetype holds or takes in,
 * by one measure at a time, laid out as a treemap to zoom into. Built from what the build
 * already counts (index sizes and caps, licence use, events a day); nothing new is collected.
 *
 * A sourcetype's size in an index is an estimate: the index's size split by the sourcetype's
 * share of the index's events (its own count there).
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { dataFlow, type FlowIndex } from "./dataFlow";

export type Measure = "disk" | "licence" | "daily" | "stored";

export const MEASURES: { id: Measure; label: string; about: string }[] = [
  { id: "disk", label: "Disk size", about: "Size of the index on disk now (currentDBSizeMB)." },
  { id: "licence", label: "Licence a day", about: "Average licence use a day, from the licence usage log." },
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
  const t0 = Date.parse(String(o.earliestEvent ?? "").replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
  const t1 = Date.parse(String(o.latestEvent ?? "").replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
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

function measureOf(f: IndexFacts, m: Measure): number {
  const v = m === "disk" ? f.diskMB : m === "licence" ? f.licenceMBPerDay : m === "daily" ? f.perDay : f.stored;
  return v && v > 0 ? v : 0;
}

/** The size tree: stacks (when more than one), their indexes, and each index's sourcetypes. */
export function sizeTree(catalog: Catalog, m: Measure, opts: { internal?: boolean; flows?: FlowIndex[] } = {}): SizeNode {
  const flows = opts.flows ?? dataFlow(catalog).indexes;
  const byStack = new Map<string, SizeNode[]>();
  for (const fi of flows) {
    const f = indexFacts(fi);
    if (f.internal && !opts.internal) continue;
    const value = measureOf(f, m);
    if (!value) continue;
    // Sourcetypes by their share of the index's events.
    const total = fi.sourcetypes.reduce((t, s) => t + s.perDay, 0);
    const children: SizeNode[] = total > 0
      ? fi.sourcetypes.filter((s) => s.perDay > 0).map((s) => ({
        id: `${fi.index.id}>${s.st.id}`, name: s.st.name, kind: "sourcetype", value: (value * s.perDay) / total,
        entity: s.st, index: f, estimated: m !== "daily",
      }))
      : [];
    const node: SizeNode = { id: fi.index.id, name: fi.index.name, kind: "index", value, entity: fi.index, index: f };
    if (children.length > 1 || (children.length === 1 && children[0].name !== fi.index.name)) node.children = children.sort((a, b) => b.value - a.value);
    byStack.set(fi.index.instance, [...(byStack.get(fi.index.instance) ?? []), node]);
  }
  const name = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const stacks: SizeNode[] = [...byStack].map(([id, kids]) => ({
    id: `stack:${id}`, name: name(id), kind: "stack", value: kids.reduce((t, k) => t + k.value, 0), children: kids.sort((a, b) => b.value - a.value),
  }));
  stacks.sort((a, b) => b.value - a.value);
  const top = stacks.length === 1 ? stacks[0].children! : stacks;
  return { id: "root", name: "Everything", kind: "root", value: top.reduce((t, k) => t + k.value, 0), children: top };
}

/** The largest `max` children, the rest as one "other" node. */
export function topWithOther(nodes: SizeNode[], max: number, parentId: string): SizeNode[] {
  max = Math.max(2, max); // so the "smaller" node always holds fewer than its parent
  if (nodes.length <= max) return nodes;
  const rest = nodes.slice(max - 1);
  return [...nodes.slice(0, max - 1), {
    id: `${parentId}>other`, name: `${rest.length.toLocaleString()} smaller`, kind: "other", count: rest.length,
    value: rest.reduce((t, n) => t + n.value, 0), children: rest,
  }];
}

/** The children as drawn: the largest, the rest as one "smaller" node. */
export const TILE_MAX = 40;
export const partsOf = (n: SizeNode, max = TILE_MAX) => topWithOther(n.children ?? [], max, n.id);

/** The path from the root to a node, through the parts as drawn (so "smaller" can be opened). */
export function findNode(root: SizeNode, id: string, max = TILE_MAX): SizeNode[] | undefined {
  if (root.id === id) return [root];
  for (const c of partsOf(root, max)) {
    const p = findNode(c, id, max);
    if (p) return [root, ...p];
  }
  return undefined;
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
  if (mb >= 1024 * 1024) return `${(mb / 1024 / 1024).toFixed(1)} TB`;
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  if (mb >= 1) return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(mb * 1024))} KB`;
}

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
export function valueText(v: number, m: Measure): string {
  if (m === "disk") return mbText(v);
  if (m === "licence") return `${mbText(v)} a day`;
  if (m === "daily") return `${compact.format(v)} a day`;
  return `${compact.format(v)} events`;
}
