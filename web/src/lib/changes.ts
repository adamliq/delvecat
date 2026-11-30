import type { Catalog } from "./catalog";

export type DiffRow = { key: string; before?: unknown; after?: unknown };
export interface BuildChanges {
  generatedAt: string;
  previousGeneratedAt: string;
  added: string[];
  modified: string[];
  removed: { id: string; type: string; name: string }[];
  details: Record<string, DiffRow[]>;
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
    if (c.modified.includes(id)) out.push({ generatedAt: c.generatedAt, kind: "modified", rows: c.details[id] ?? [] });
    else if (c.added.includes(id)) out.push({ generatedAt: c.generatedAt, kind: "added", rows: [] });
  }
  return out;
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
  const removedInfo = new Map<string, { id: string; type: string; name: string }>();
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
        t.rows.set(r.key, { key: r.key, before: had ? had.before : r.before, after: r.after });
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
      const rows = [...t.rows.values()].filter((r) => JSON.stringify(r.before) !== JSON.stringify(r.after));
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
  return [...m.values()].sort((a, b) => b.added + b.modified + b.removed - (a.added + a.modified + a.removed) || a.type.localeCompare(b.type));
}
