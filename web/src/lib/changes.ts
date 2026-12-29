import type { Catalog } from "./catalog";
import { inOrder } from "./order";

export type DiffRow = { key: string; before?: unknown; after?: unknown; added?: unknown[]; removed?: unknown[] };

/** The items a list setting gained and lost: as the build recorded them, else (older builds)
 * worked out from before and after when both are whole lists. */
export function listChange(r: DiffRow): { added: unknown[]; removed: unknown[] } | undefined {
  if (r.added || r.removed) return { added: r.added ?? [], removed: r.removed ?? [] };
  const list = (v: unknown): unknown[] | undefined => {
    if (v === null || v === undefined) return [];
    if (Array.isArray(v)) return v;
    if (typeof v === "string" && v.startsWith("[") && v.endsWith("]")) {
      try { const x = JSON.parse(v); return Array.isArray(x) ? x : undefined; } catch { return undefined; }
    }
    return undefined;
  };
  const a = list(r.before), b = list(r.after);
  if (!a || !b || (!Array.isArray(r.before) && typeof r.before !== "string" && !Array.isArray(r.after) && typeof r.after !== "string")) return undefined;
  const was = new Set(a.map(String)), now = new Set(b.map(String));
  return { added: b.filter((x) => !was.has(String(x))), removed: a.filter((x) => !now.has(String(x))) };
}
/** A removed object as a build lists it; servers, deployment clients and fields also keep
 * what the Platform and Schemas views group them by. */
export interface RemovedRecord { id: string; type: string; name: string; roles?: string[]; serverClasses?: string[]; displayName?: string; sampled?: boolean; sensitive?: boolean; domain?: string; dataProducts?: string[] }

export interface BuildChanges {
  generatedAt: string;
  previousGeneratedAt: string;
  added: string[];
  modified: string[];
  removed: RemovedRecord[];
  details: Record<string, DiffRow[]>;
  /** Relationships gained and lost (counted by type, some listed). */
  relationships?: Relationships;
}

export interface ChangedLink { from: string; type: string; to: string }
export interface Relationships {
  counts: Record<string, { added?: number; removed?: number }>;
  added: ChangedLink[];
  removed: ChangedLink[];
}

/** Relationship changes over a range of builds (as combineChanges): counts add up; a link
 * gained then lost again (or lost then gained) drops out of the lists. */
export function combineRelationships(builds: BuildChanges[], to: number, from: number): Relationships | undefined {
  if (!(from > to) || to < 0 || from > builds.length) return undefined;
  const counts: Relationships["counts"] = {};
  const net = new Map<string, { link: ChangedLink; state: "added" | "removed" }>();
  let any = false;
  for (const step of builds.slice(to, from).reverse()) {
    const r = step.relationships;
    if (!r) continue;
    any = true;
    for (const [t, c] of Object.entries(r.counts)) {
      const x = (counts[t] ??= { added: 0, removed: 0 });
      x.added = (x.added ?? 0) + (c.added ?? 0); x.removed = (x.removed ?? 0) + (c.removed ?? 0);
    }
    for (const [state, list] of [["added", r.added], ["removed", r.removed]] as const) {
      for (const link of list) {
        const k = `${link.from}|${link.type}|${link.to}`;
        const had = net.get(k);
        if (had && had.state !== state) net.delete(k); else net.set(k, { link, state });
      }
    }
  }
  if (!any) return undefined;
  const pick = (state: "added" | "removed") => [...net.values()].filter((x) => x.state === state).map((x) => x.link);
  return { counts, added: pick("added"), removed: pick("removed") };
}

/** The changes of this build and the earlier ones kept with it, newest first. */
export function buildChanges(catalog: Catalog): BuildChanges[] {
  const b = catalog.bundle;
  const norm = (c: NonNullable<typeof b.changes>, at: string): BuildChanges => ({
    generatedAt: at,
    previousGeneratedAt: c.previousGeneratedAt,
    added: c.added,
    modified: c.modified,
    removed: c.removed as BuildChanges["removed"],
    details: (c.details ?? {}) as Record<string, DiffRow[]>,
    ...(c.relationships ? { relationships: c.relationships as Relationships } : {}),
  });
  if (!b.changes) return [];
  return [
    norm(b.changes, b.generatedAt),
    ...(b.changeHistory ?? []).filter((c) => c.generatedAt).map((c) => norm(c, c.generatedAt as string)),
  ];
}

export interface ObjectChange {
  generatedAt: string;
  kind: "added" | "modified";
  rows: DiffRow[];
}

/** When this object was added or changed, over the builds kept, newest first. */
export function objectHistory(catalog: Catalog, id: string): ObjectChange[] {
  const out: ObjectChange[] = [];
  for (const c of buildChanges(catalog)) {
    if (idSet(c.modified).has(id)) out.push({ generatedAt: c.generatedAt, kind: "modified", rows: c.details[id] ?? [] });
    else if (idSet(c.added).has(id)) out.push({ generatedAt: c.generatedAt, kind: "added", rows: [] });
  }
  return out;
}

const idSets = new WeakMap<string[], Set<string>>();

/** A build's added or modified ids as a set, made once per list (they are the catalog's own,
 * kept as long as it is): looking an object up is then quick however many changed. */
function idSet(ids: string[]): Set<string> {
  let s = idSets.get(ids);
  if (!s) idSets.set(ids, (s = new Set(ids)));
  return s;
}

/** The times a catalog can be compared at, newest first: each build kept, and the one before
 * the oldest (point i is after builds[i]; point builds.length is before the oldest). */
export function buildPoints(builds: BuildChanges[]): string[] {
  if (!builds.length) return [];
  return [...builds.map((b) => b.generatedAt), builds[builds.length - 1].previousGeneratedAt];
}

export interface RangeChanges extends BuildChanges {
  /** How many builds the range spans. */
  steps: number;
  /** Modified objects some of whose changes have no details kept (older builds keep fewer). */
  partial: Set<string>;
  /** Objects removed and added again in the range: there at both ends, rebuilt in between. */
  readded: Set<string>;
}

/**
 * What changed between two points (indexes into buildPoints: `from` older, `to` newer), as
 * one difference: added and later removed is nothing; removed and added again, or changed in
 * several builds, is modified; a setting changed twice shows its first before and last after.
 */
export function combineChanges(builds: BuildChanges[], to: number, from: number): RangeChanges | undefined {
  if (!(from > to) || to < 0 || from > builds.length) return undefined;
  // Oldest first.
  const steps = builds.slice(to, from).reverse();
  type Track = { first: "added" | "modified" | "removed"; last: "added" | "modified" | "removed"; rows: Map<string, DiffRow>; partial: boolean; readded: boolean };
  const track = new Map<string, Track>();
  const removedInfo = new Map<string, RemovedRecord>();
  const note = (id: string, kind: Track["first"], step: BuildChanges) => {
    let t = track.get(id);
    if (!t) track.set(id, (t = { first: kind, last: kind, rows: new Map(), partial: false, readded: false }));
    else {
      if (t.last === "removed" && kind === "added") t.readded = true;
      t.last = kind;
    }
    if (kind === "modified") {
      const rows = step.details[id];
      if (!rows) t.partial = true;
      for (const r of rows ?? []) {
        const had = t.rows.get(r.key);
        const next: DiffRow = { key: r.key, before: had ? had.before : r.before, after: r.after };
        // A list: added then removed again is no change.
        const items = listChange(r);
        if (items) {
          const add = new Set((had?.added ?? []).map(String)), rem = new Set((had?.removed ?? []).map(String));
          for (const x of items.added) { const k = String(x); if (rem.has(k)) rem.delete(k); else add.add(k); }
          for (const x of items.removed) { const k = String(x); if (add.has(k)) add.delete(k); else rem.add(k); }
          next.added = [...add].sort(); next.removed = [...rem].sort();
        }
        t.rows.set(r.key, next);
      }
    }
  };
  for (const s of steps) {
    // Within one build an object is in one list only.
    for (const r of s.removed) { note(r.id, "removed", s); removedInfo.set(r.id, r); }
    for (const id of s.added) note(id, "added", s);
    for (const id of s.modified) note(id, "modified", s);
  }
  const added: string[] = [], modified: string[] = [], removed: RangeChanges["removed"] = [];
  const details: Record<string, DiffRow[]> = {};
  const partial = new Set<string>(), readded = new Set<string>();
  for (const [id, t] of track) {
    const atStart = t.first !== "added";
    const atEnd = t.last !== "removed";
    if (!atStart && atEnd) added.push(id);
    else if (atStart && !atEnd) removed.push(removedInfo.get(id)!);
    else if (atStart && atEnd) {
      // A setting changed and then changed back is no change.
      const rows = [...t.rows.values()].filter((r) => (r.added || r.removed ? (r.added?.length ?? 0) + (r.removed?.length ?? 0) > 0 : JSON.stringify(r.before) !== JSON.stringify(r.after)));
      if (!rows.length && !t.partial && !t.readded) continue;
      modified.push(id);
      if (rows.length) details[id] = rows;
      if (t.partial) partial.add(id);
      if (t.readded) readded.add(id);
    }
  }
  return {
    generatedAt: builds[to].generatedAt, previousGeneratedAt: builds[from - 1].previousGeneratedAt,
    added, modified, removed, details, steps: steps.length, partial, readded,
  };
}

/** Added, modified and removed counts by type, the most changed type first. */
export function changesByType(c: { added: string[]; modified: string[]; removed: { type: string }[] }, typeOf: (id: string) => string) {
  const m = new Map<string, { type: string; added: number; modified: number; removed: number }>();
  const row = (t: string) => { let r = m.get(t); if (!r) m.set(t, (r = { type: t, added: 0, modified: 0, removed: 0 })); return r; };
  for (const id of c.added) row(typeOf(id)).added++;
  for (const id of c.modified) row(typeOf(id)).modified++;
  for (const r of c.removed) row(r.type).removed++;
  return [...m.values()].sort((a, b) => b.added + b.modified + b.removed - (a.added + a.modified + a.removed) || inOrder(a.type, b.type));
}

export interface CapabilityChange {
  capability: string;
  /** Roles given it, and roles it was taken from (directly, or inherited from a role). */
  granted: { role: string; id: string; inherited: boolean; moved?: boolean }[];
  revoked: { role: string; id: string; inherited: boolean }[];
  /** The capability itself was defined (authorize.conf) or removed. */
  defined?: "added" | "removed";
}

/** Capabilities granted, taken away, defined and removed: from changed roles' capability
 * lists (their own and inherited) and from capability objects added and removed. */
export function capabilityChanges(c: { added: string[]; modified: string[]; removed: { id: string; type: string; name: string }[]; details: Record<string, DiffRow[]> }, nameOf: (id: string) => { type: string; name: string }): CapabilityChange[] {
  const m = new Map<string, CapabilityChange>();
  const of = (cap: string) => { let x = m.get(cap); if (!x) m.set(cap, (x = { capability: cap, granted: [], revoked: [] })); return x; };
  for (const id of c.modified) {
    const who = nameOf(id);
    if (who.type !== "role") continue;
    for (const r of c.details[id] ?? []) {
      const inherited = r.key === "properties.importedCapabilities";
      if (r.key !== "properties.capabilities" && !inherited) continue;
      const items = listChange(r);
      for (const x of items?.added ?? []) of(String(x)).granted.push({ role: who.name, id, inherited });
      for (const x of items?.removed ?? []) of(String(x)).revoked.push({ role: who.name, id, inherited });
    }
  }
  // Taken from a role's own list and inherited instead (or the other way): it can still do
  // it. One entry, marked as moved, not a grant and a removal.
  for (const x of m.values()) {
    x.revoked = x.revoked.filter((r) => {
      const g = x.granted.find((g) => g.id === r.id && g.inherited !== r.inherited);
      if (g) g.moved = true;
      return !g;
    });
  }
  for (const id of c.added) { const x = nameOf(id); if (x.type === "capability") of(x.name).defined = "added"; }
  for (const r of c.removed) if (r.type === "capability") of(r.name).defined = "removed";
  // Real changes first: a capability only moved between own and inherited is no change in
  // what the role can do.
  const real = (x: CapabilityChange) => x.defined || x.revoked.length || x.granted.some((g) => !g.moved);
  return [...m.values()].sort((a, b) => Number(!real(a)) - Number(!real(b)) || inOrder(a.capability, b.capability));
}
