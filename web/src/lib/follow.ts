/**
 * Objects, domains and data products followed in this browser, and what changed for them
 * since they were last looked at (Home, Followed). Ids only are stored, as for objects
 * viewed recently: nothing leaves the browser unless the list is exported.
 *
 * A domain is followed as "@domain:<name>", a data product as "@product:<name>"; both cover
 * their indexes and sourcetypes. An object is followed by its id.
 */
import { useSyncExternalStore } from "react";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { buildChanges, combineChanges, combineRelationships, type BuildChanges, type ChangedLink, type DiffRow, type RemovedRecord } from "./changes";
import { dataProducts, domainIndex, productAssets } from "./domains";
import type { Risk } from "./risk";
import { domainPath, entityPath, productPath } from "./routes";

const KEY = "delvecat.follow";
const SEEN_KEY = "delvecat.follow.seen";
/** Followed items kept at most. */
export const FOLLOW_MAX = 500;
/** Finding keys kept per item for "fixed since you looked". */
const SNAPSHOT_MAX = 2000;
/** Finding keys kept over all items (about 60 bytes each), well inside a browser's storage. */
const SNAPSHOT_TOTAL = 30000;

export const DOMAIN_PREFIX = "@domain:";
export const PRODUCT_PREFIX = "@product:";
export const domainFollowId = (name: string) => DOMAIN_PREFIX + name;
export const productFollowId = (name: string) => PRODUCT_PREFIX + name;

/** When an item was last looked at: the build then shown, and its findings' keys. */
export interface Seen {
  at: string;
  findings?: string[];
  /** When it was marked as seen (absent for a new follow, which starts at the build before). */
  looked?: string;
}

let memory: string[] = [];
let seenMemory: Record<string, Seen> = {};
const listeners = new Set<() => void>();
let snapshot: string[] | undefined;
/** Keys whose last write failed (storage full or blocked): the in-memory copy wins for them. */
const unsaved = new Set<string>();

function read<T>(key: string, fallback: T, ok: (v: unknown) => v is T): T {
  try {
    const raw = globalThis.localStorage?.getItem(key);
    if (raw === null || raw === undefined) return fallback;
    const v: unknown = JSON.parse(raw);
    return ok(v) ? v : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown): void {
  try {
    globalThis.localStorage?.setItem(key, JSON.stringify(value));
    unsaved.delete(key);
  } catch {
    // storage blocked or full: kept for this page session, and read from memory
    unsaved.add(key);
  }
}

const isIdList = (v: unknown): v is string[] => Array.isArray(v);
const isSeenMap = (v: unknown): v is Record<string, Seen> => !!v && typeof v === "object" && !Array.isArray(v);

function clean(ids: readonly unknown[]): string[] {
  return [...new Set(ids.filter((x): x is string => typeof x === "string" && x.length > 0 && x.length <= 2000))].slice(0, FOLLOW_MAX);
}

export function followedIds(): string[] {
  if (snapshot) return snapshot;
  if (unsaved.has(KEY)) return (snapshot = [...memory]);
  const stored = read<string[] | null>(KEY, null, (v): v is string[] | null => v === null || isIdList(v));
  snapshot = stored ? clean(stored) : [...memory];
  return snapshot;
}

function seenAll(): Record<string, Seen> {
  return unsaved.has(SEEN_KEY) ? seenMemory : read(SEEN_KEY, seenMemory, isSeenMap);
}

export function seenOf(id: string): Seen | undefined {
  const s = seenAll()[id];
  return s && typeof s.at === "string" ? s : undefined;
}

function notify() {
  snapshot = undefined;
  for (const l of listeners) l();
}

function setIds(ids: string[]) {
  memory = clean(ids);
  write(KEY, memory);
  notify();
}

function setSeen(next: Record<string, Seen>) {
  seenMemory = next;
  write(SEEN_KEY, next);
  notify();
}

export const isFollowed = (id: string): boolean => followedIds().includes(id);

/**
 * Follow an item. Its "last looked" starts at the build before this one, so the first look
 * shows what the latest build changed; without earlier builds, at this one. Its findings
 * then are taken as the ones it has now and the ones the latest build fixed or dropped
 * (resolvedFindings), so the first look also lists those as gone.
 */
export function follow(id: string, catalog?: Catalog): void {
  if (isFollowed(id)) return;
  setIds([...followedIds(), id]);
  const b = catalog?.bundle;
  if (!catalog || !b || seenOf(id)) return;
  const all = seenAll();
  const target = followTarget(catalog, id);
  const keys = findingKeys(target.members, snapshotBudget(Object.keys(all).length + 1));
  if (b.changes) {
    const covered = memberIdSet(catalog, target, b.changes.removed ?? []);
    for (const r of b.resolvedFindings ?? []) if (covered.has(r.id) && keys.length < SNAPSHOT_MAX) keys.push(findingKey(r.id, r.check));
  }
  setSeen({ ...all, [id]: { at: b.changes?.previousGeneratedAt ?? b.generatedAt, findings: keys } });
}

export function unfollow(id: string): void {
  setIds(followedIds().filter((x) => x !== id));
  const all = { ...seenAll() };
  if (id in all) { delete all[id]; setSeen(all); }
}

export function toggleFollow(id: string, catalog?: Catalog): void {
  if (isFollowed(id)) unfollow(id); else follow(id, catalog);
}

function subscribe(l: () => void): () => void {
  listeners.add(l);
  const onStorage = (e: StorageEvent) => { if (e.key === KEY || e.key === SEEN_KEY) notify(); };
  globalThis.addEventListener?.("storage", onStorage);
  return () => { listeners.delete(l); globalThis.removeEventListener?.("storage", onStorage); };
}

/** The followed ids; re-renders when they change (here or in another tab). */
export function useFollowed(): string[] {
  return useSyncExternalStore(subscribe, followedIds, followedIds);
}

/** The followed list as a file a team can share: ids only. */
export function exportFollowList(ids: readonly string[] = followedIds()): string {
  return JSON.stringify({ kind: "delvecat.follow", version: 1, ids: [...ids] }, null, 2) + "\n";
}

/** The ids of a follow list file (or a bare JSON list of ids); throws on anything else. */
export function parseFollowList(text: string): string[] {
  let v: unknown;
  try { v = JSON.parse(text); } catch { throw new Error("The file is not JSON."); }
  const ids = Array.isArray(v) ? v : v && typeof v === "object" && Array.isArray((v as { ids?: unknown }).ids) ? (v as { ids: unknown[] }).ids : undefined;
  if (!ids) throw new Error("The file holds no follow list (an \"ids\" list).");
  return clean(ids);
}

/** Add the ids of a follow list to this browser's: how many were new. */
export function importFollowList(text: string, catalog?: Catalog): number {
  const have = new Set(followedIds());
  const fresh = parseFollowList(text).filter((id) => !have.has(id));
  for (const id of fresh) follow(id, catalog);
  return fresh.length;
}

/** What a followed id names: an object, a domain or a data product (or nothing any more). */
export interface FollowTarget {
  id: string;
  kind: "object" | "domain" | "product";
  label: string;
  /** Page to open. */
  to: string;
  entity?: Entity;
  /** The objects it covers: the object itself, or a domain's or product's indexes and sourcetypes. */
  members: Entity[];
  /** Not in this catalog. */
  missing: boolean;
}

const MEMBER_TYPES: ReadonlySet<string> = new Set(["index", "sourcetype"]);

export function followTarget(catalog: Catalog, id: string): FollowTarget {
  if (id.startsWith(DOMAIN_PREFIX)) {
    const name = id.slice(DOMAIN_PREFIX.length);
    // A domain used on objects but not defined in the annotations is still one.
    const assets = domainIndex(catalog).assets(name);
    const known = assets.length > 0 || (catalog.bundle.domains ?? []).some((d) => d.name === name);
    const members = assets.filter((e) => MEMBER_TYPES.has(e.type));
    return { id, kind: "domain", label: name, to: domainPath(name), members, missing: !known };
  }
  if (id.startsWith(PRODUCT_PREFIX)) {
    const name = id.slice(PRODUCT_PREFIX.length);
    const p = dataProducts(catalog).find((x) => x.name === name);
    const members = p ? productAssets(catalog, p).filter((e) => MEMBER_TYPES.has(e.type)) : [];
    return { id, kind: "product", label: name, to: productPath(name), members, missing: !p };
  }
  const e = catalog.byId.get(id);
  const [, , ...rest] = id.split(":");
  return { id, kind: "object", label: e ? e.displayName ?? e.name : rest.join(":") || id, to: entityPath(id), entity: e, members: e ? [e] : [], missing: !e };
}

/** A finding's key, as snapshots keep it. */
export const findingKey = (id: string, check: string) => `${id}|${check}`;

/** Finding keys kept per item when this many are followed: the total stays bounded. */
const snapshotBudget = (items: number) => Math.min(SNAPSHOT_MAX, Math.floor(SNAPSHOT_TOTAL / Math.max(1, items)));

function findingKeys(members: readonly Entity[], max = SNAPSHOT_MAX): string[] {
  const out: string[] = [];
  for (const e of members) for (const c of e.health?.checks ?? []) if (c.status === "warning" || c.status === "critical") out.push(findingKey(e.id, c.check));
  return out.slice(0, max);
}

/**
 * The ids an item covers: its members now, and its removed ones (a followed object
 * itself; for a domain or data product, the removed indexes and sourcetypes that were in it,
 * as the removed records or the product's asset list name them).
 */
function memberIdSet(catalog: Catalog, target: FollowTarget, removed: readonly RemovedRecord[]): Set<string> {
  const ids = new Set(target.members.map((e) => e.id));
  if (target.kind === "object") ids.add(target.id);
  else if (target.kind === "domain") {
    const names = domainIndex(catalog).subtree(target.label);
    for (const r of removed) if (MEMBER_TYPES.has(r.type) && r.domain && names.has(r.domain)) ids.add(r.id);
  } else {
    const p = dataProducts(catalog).find((x) => x.name === target.label);
    const listed = new Set(p?.assets ?? []);
    for (const r of removed) if (MEMBER_TYPES.has(r.type) && (listed.has(r.id) || r.dataProducts?.includes(target.label))) ids.add(r.id);
  }
  return ids;
}

/** Mark items as looked at now: this build, and the findings they have. */
export function markSeen(catalog: Catalog, ids: readonly string[] = followedIds()): void {
  const all = { ...seenAll() };
  const looked = new Date().toISOString();
  const max = snapshotBudget(new Set([...Object.keys(all), ...ids]).size);
  for (const id of ids) all[id] = { at: catalog.bundle.generatedAt, looked, findings: findingKeys(followTarget(catalog, id).members, max) };
  setSeen(all);
}

export interface FeedFinding { entity: Entity; check: string; status: "warning" | "critical"; message: string; since?: string }
export interface GoneFinding { id: string; check: string; entity?: Entity }

export interface FollowFeed {
  target: FollowTarget;
  seen?: Seen;
  /** Builds since the last look counted (up to the kept builds). */
  steps: number;
  /** The last look is older than the oldest build kept: only the kept builds are counted. */
  capped: boolean;
  added: Entity[];
  modified: { entity: Entity; rows: DiffRow[] }[];
  removed: RemovedRecord[];
  linksGained: ChangedLink[];
  linksLost: ChangedLink[];
  newFindings: FeedFinding[];
  goneFindings: GoneFinding[];
  /** Members put at risk by a problem upstream. */
  atRisk: { entity: Entity; risk: Risk }[];
}

/** How many of the newest builds came after a time (index into buildPoints for "from"). */
function stepsSince(builds: BuildChanges[], at: string): { steps: number; capped: boolean } {
  const t = Date.parse(at);
  if (Number.isNaN(t)) return { steps: builds.length, capped: true };
  let n = 0;
  while (n < builds.length && Date.parse(builds[n].generatedAt) > t) n++;
  const oldest = builds.length ? Date.parse(builds[builds.length - 1].previousGeneratedAt) : t;
  return { steps: n, capped: n === builds.length && t < oldest };
}

/**
 * What changed for one followed item since it was last looked at: its objects added,
 * modified and removed over the builds since (up to the builds kept), relationships gained
 * and lost, findings first seen since then, findings gone since (from the keys kept at the
 * last look), and whether anything upstream puts it at risk.
 */
export function followFeed(catalog: Catalog, id: string, risk?: Map<string, Risk>, builds: BuildChanges[] = buildChanges(catalog)): FollowFeed {
  const target = followTarget(catalog, id);
  const seen = seenOf(id);
  const { steps, capped } = seen ? stepsSince(builds, seen.at) : { steps: Math.min(1, builds.length), capped: false };
  const range = steps > 0 ? combineChanges(builds, 0, steps) : undefined;
  const rels = steps > 0 ? combineRelationships(builds, 0, steps) : undefined;
  const added: Entity[] = [];
  const modified: FollowFeed["modified"] = [];
  const removed: RemovedRecord[] = [];
  // Members removed since are still covered: their removal and lost relationships show.
  const memberIds = memberIdSet(catalog, target, range?.removed ?? []);
  if (range) {
    for (const x of range.added) if (memberIds.has(x)) { const e = catalog.byId.get(x); if (e) added.push(e); }
    for (const x of range.modified) if (memberIds.has(x)) { const e = catalog.byId.get(x); if (e) modified.push({ entity: e, rows: range.details[x] ?? [] }); }
    for (const r of range.removed) if (memberIds.has(r.id)) removed.push(r);
  }
  const touches = (l: ChangedLink) => memberIds.has(l.from) || memberIds.has(l.to);
  const linksGained = rels?.added.filter(touches) ?? [];
  const linksLost = rels?.removed.filter(touches) ?? [];
  const since = seen ? Date.parse(seen.at) : NaN;
  const newFindings: FeedFinding[] = [];
  const now = new Set<string>();
  for (const e of target.members) {
    for (const c of e.health?.checks ?? []) {
      if (c.status !== "warning" && c.status !== "critical") continue;
      now.add(findingKey(e.id, c.check));
      const first = c.since ? Date.parse(c.since) : NaN;
      // First seen after the last look; without a date, new only if the object is.
      if ((!Number.isNaN(first) && !Number.isNaN(since) && first > since) || (Number.isNaN(first) && added.includes(e))) {
        newFindings.push({ entity: e, check: c.check, status: c.status, message: c.message, since: c.since });
      }
    }
  }
  const goneFindings: GoneFinding[] = [];
  for (const k of seen?.findings ?? []) {
    if (now.has(k)) continue;
    const at = k.lastIndexOf("|");
    const eid = k.slice(0, at), check = k.slice(at + 1);
    goneFindings.push({ id: eid, check, entity: catalog.byId.get(eid) });
  }
  const atRisk: FollowFeed["atRisk"] = [];
  if (risk) for (const e of target.members) { const r = risk.get(e.id); if (r) atRisk.push({ entity: e, risk: r }); }
  return { target, seen, steps, capped, added, modified, removed, linksGained, linksLost, newFindings, goneFindings, atRisk };
}

/** Whether a feed has anything to say. */
export const feedEmpty = (f: FollowFeed): boolean =>
  !f.added.length && !f.modified.length && !f.removed.length && !f.linksGained.length && !f.linksLost.length && !f.newFindings.length && !f.goneFindings.length && !f.atRisk.length;

/** Reset the in-memory copies (tests). @internal */
export function resetFollowForTests(): void {
  memory = [];
  seenMemory = {};
  unsaved.clear();
  notify();
}
