/**
 * "Enable next": disabled detections that would work as soon as they are switched on (their
 * only blocker is that they are disabled: the data is there, what they refer to resolves, a
 * data model they read summaries of is accelerated, and their owner may search the indexes
 * they read), ranked by the ATT&CK coverage they would
 * add, with the data that already feeds them and ESCU's notes on implementing them.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { AttackData, Coverage, DetectionStatus } from "./coverage";
import { anyUpstream } from "./lineage";
import type { NavigatorLayer } from "./attackExport";
import { indexMatches, roleDenies } from "./accessMatrix";

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const observed = (e: Entity) => (props(e).observed ?? {}) as Record<string, unknown>;
const works = (d: DetectionStatus) => d.state === "ready" || d.state === "conflict";

/** Accelerated data models by stack and name: their own setting, or a summary Splunk keeps
 * for them (as the summariesOnlyUnaccelerated health check counts them). */
const acceleratedCache = new WeakMap<Catalog, Set<string>>();
function acceleratedModels(catalog: Catalog): Set<string> {
  let set = acceleratedCache.get(catalog);
  if (set) return set;
  set = new Set();
  for (const m of catalog.ofType("dataModel")) if (props(m).accelerated) set.add(`${m.instance}|${m.name}`);
  for (const s of catalog.ofType("accelerationSummary")) {
    const model = props(s).dataModel;
    if (typeof model === "string" && model) set.add(`${s.instance}|${model}`);
  }
  acceleratedCache.set(catalog, set);
  return set;
}

/** A data model it reads summaries of (summariesonly=true) that is not accelerated: it would
 * find nothing. Only for a model the catalog has (one not installed is a blocker already). */
export function summariesBlocked(catalog: Catalog, d: DetectionStatus): string | undefined {
  const only = ((d.entity.lineage ?? {}) as { summariesOnly?: string[] }).summariesOnly ?? [];
  if (!only.length) return undefined;
  const accelerated = acceleratedModels(catalog);
  for (const name of only) {
    const model = name.split(".")[0];
    const m = catalog.findOne(d.entity.instance, "dataModel", model)
      ?? catalog.edgesFrom(d.entity.id).map((x) => catalog.byId.get(x.to)).find((t) => t?.type === "dataModel" && t.name === model);
    if (m && !accelerated.has(`${m.instance}|${m.name}`)) return m.name;
  }
  return undefined;
}

/** Owners whose access is not a person's (as the health checks leave them out). */
const SYSTEM_OWNERS = new Set(["nobody", "admin", "splunk-system-user", "system", ""]);
const strings = (e: Entity, k: string): string[] => {
  const v = props(e)[k];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && !!x) : [];
};

/** Whether a role may search an index: its own and inherited srchIndexesAllowed, less its
 * srchIndexesDisallowed (as the ownerCannotSearch health check reads them). */
function roleReaches(role: Entity, index: string): boolean {
  const allowed = [...strings(role, "srchIndexesAllowed"), ...strings(role, "importedSrchIndexesAllowed")].filter((x) => !x.startsWith("federated:"));
  return allowed.some((p) => indexMatches(p, index)) && !roleDenies(role, index);
}

/** The indexes its owner has no role to search, of those it reads and means to read (a search
 * with an index wildcard reads whatever its owner may: only the indexes it names count). A
 * disabled detection gets no health checks, so this is the ownerCannotSearch check done here.
 * Empty when it cannot be told: no owner, a system owner, or a role the catalog lacks. */
export function ownerCannotSearch(catalog: Catalog, d: DetectionStatus): string[] {
  const e = d.entity;
  const owner = e.owner ?? "";
  if (SYSTEM_OWNERS.has(owner)) return [];
  const read = catalog.edgesFrom(e.id).filter((x) => x.type === "reads").map((x) => catalog.byId.get(x.to)).filter((t): t is Entity => t?.type === "index");
  if (!read.length) return [];
  const user = catalog.findOne(e.instance, "user", owner);
  if (!user) return [];
  const names = strings(user, "roles");
  const roles = names.map((n) => catalog.findOne(e.instance, "role", n));
  if (!names.length || roles.some((r) => !r)) return [];
  const spl = String(props(e).search ?? "");
  const terms = [...spl.matchAll(/\bindex\s*=\s*"?([^\s")|]+)"?/gi)].map((m) => m[1]);
  for (const m of spl.matchAll(/\bindex\s+in\s*\(([^)]*)\)/gi)) terms.push(...m[1].replace(/,/g, " ").split(/\s+/).map((t) => t.replace(/"/g, "")).filter(Boolean));
  const named = new Set(terms.filter((t) => !/[*?]/.test(t)).map((t) => t.toLowerCase()));
  const plainInStack = catalog.ofType("index").filter((x) => x.instance === e.instance && !x.name.startsWith("_")).length;
  const plainUnnamed = read.filter((x) => !named.has(x.name.toLowerCase()) && !x.name.startsWith("_")).length;
  const wild = terms.some((t) => /[*?]/.test(t)) || (plainInStack > 1 && plainUnnamed >= plainInStack);
  const expected = read.filter((x) => !wild || named.has(x.name.toLowerCase()));
  return [...new Set(expected.filter((x) => !roles.some((r) => roleReaches(r!, x.name))).map((x) => x.name))].sort();
}

/** What stops a disabled detection beyond being disabled, that its blockers cannot say (a
 * disabled detection gets no health checks): an unaccelerated data model it reads summaries
 * of, or indexes its owner cannot search. Undefined when nothing does. Kept per detection. */
const extraCache = new WeakMap<Entity, { text?: string }>();
export function disabledBlocker(catalog: Catalog, d: DetectionStatus): string | undefined {
  const hit = extraCache.get(d.entity);
  if (hit) return hit.text;
  const model = summariesBlocked(catalog, d);
  const denied = model ? [] : ownerCannotSearch(catalog, d);
  const text = model
    ? `Searches only accelerated summaries (summariesonly=true) of ${model}, which is not accelerated: it would find nothing`
    : denied.length ? `Its owner has no role that may search ${denied.length === 1 ? "index" : "indexes"} ${denied.join(", ")}: scheduled runs use the owner's access`
    : undefined;
  extraCache.set(d.entity, text ? { text } : {});
  return text;
}

/** Disabled, and nothing else stops it. */
export function isEnableReady(catalog: Catalog, d: DetectionStatus): boolean {
  return d.state === "disabled" && d.blockers.length === 1 && d.blockers[0].state === "disabled" && !disabledBlocker(catalog, d);
}

export interface Feeds {
  dataModels: string[];
  sourcetypes: string[];
  indexes: string[];
  /** Events a day of the sourcetypes (or, with none known, the indexes) that feed it. */
  eventsPerDay?: number;
}

function windowDays(w: unknown): number {
  const m = /^-(\d+)([dhm])$/.exec(String(w ?? ""));
  if (!m) return 1;
  const n = Number(m[1]);
  return m[2] === "d" ? n : m[2] === "h" ? n / 24 : n / 1440;
}

/** The last complete day's count of a daily series (the last entry is today, still filling). */
function lastDay(o: Record<string, unknown>): number | undefined {
  const counts = ((o.dailyEvents ?? {}) as { counts?: unknown[] }).counts;
  if (!Array.isArray(counts) || !counts.length) return undefined;
  const nums = counts.map((c) => (typeof c === "number" ? c : 0));
  const last = nums.length > 1 ? Math.max(nums[nums.length - 1], nums[nums.length - 2]) : nums[0];
  return last || undefined;
}

/** The data that already reaches a detection: its data models, and the sourcetypes and
 * indexes with events upstream of it, with their events a day. */
export function feedsOf(catalog: Catalog, d: DetectionStatus): Feeds {
  const sourcetypes = new Map<string, number>(), indexes = new Map<string, number>();
  anyUpstream(catalog, d.entity.id, 10, (u) => {
    const o = observed(u);
    if (u.type === "sourcetype") {
      const n = Number(o.eventCount ?? 0);
      if (n > 0) sourcetypes.set(u.name, lastDay(o) ?? n / windowDays(o.window ?? "-24h"));
      return "stop";
    }
    if (u.type === "index") {
      if (Number(o.totalEventCount ?? 0) > 0) indexes.set(u.name, lastDay(o) ?? 0);
      return false;
    }
    if (["host", "input", "source", "forwarder", "deploymentClient", "streamForwarder"].includes(u.type)) return "stop";
    return false;
  });
  const sum = (m: Map<string, number>) => [...m.values()].reduce((a, b) => a + b, 0);
  const perDay = sourcetypes.size ? sum(sourcetypes) : sum(indexes);
  return {
    dataModels: [...new Set(d.dataModels)].sort(),
    sourcetypes: [...sourcetypes.keys()].sort(),
    indexes: [...indexes.keys()].sort(),
    ...(perDay > 0 ? { eventsPerDay: Math.round(perDay) } : {}),
  };
}

export interface EnableCandidate {
  d: DetectionStatus;
  /** Top-level techniques no detection that can fire covers, that it maps to. */
  newTechniques: string[];
  /** Tactics with no working detection that it would give one. */
  newTactics: string[];
  /** Its analytic stories: how many of their detections can fire now, of how many. */
  stories: { name: string; working: number; total: number }[];
  /** Stories in which it is the only detection that does not work yet. */
  completes: string[];
  feeds: Feeds;
  howToImplement?: string;
  knownFalsePositives?: string;
}

const storiesOf = (e: Entity): string[] => (Array.isArray(props(e).analyticStories) ? (props(e).analyticStories as string[]) : []);

/** The enable-ready detections of a coverage, ranked: techniques gained, then tactics gained,
 * then stories completed, then stories it is in, then name. */
export function enableNext(catalog: Catalog, cov: Coverage): EnableCandidate[] {
  const ready = cov.detections.filter((d) => isEnableReady(catalog, d));
  if (!ready.length) return [];
  const covered = new Set<string>();
  const columnsOf = new Map<string, string[]>();
  for (const col of cov.columns) {
    for (const c of col.cells) {
      if (c.state === "covered") covered.add(c.id);
      columnsOf.set(c.id, [...(columnsOf.get(c.id) ?? []), col.tactic.name]);
    }
  }
  const emptyTactics = new Set(cov.columns.filter((c) => !c.cells.some((x) => x.state === "covered")).map((c) => c.tactic.name));
  // Each story's detections on each stack, and how many work.
  const story = new Map<string, { working: number; total: number }>();
  for (const d of cov.detections) {
    for (const s of storiesOf(d.entity)) {
      const k = `${d.entity.instance}|${s}`;
      const v = story.get(k) ?? { working: 0, total: 0 };
      v.total++;
      if (works(d)) v.working++;
      story.set(k, v);
    }
  }
  const out = ready.map((d): EnableCandidate => {
    const tops = [...new Set(d.techniques.map((t) => t.split(".")[0]))];
    const newTechniques = tops.filter((t) => columnsOf.has(t) && !covered.has(t)).sort();
    const newTactics = [...new Set(tops.flatMap((t) => columnsOf.get(t) ?? []).filter((t) => emptyTactics.has(t)))].sort();
    const stories = storiesOf(d.entity).map((name) => ({ name, ...(story.get(`${d.entity.instance}|${name}`) ?? { working: 0, total: 1 }) }));
    const p = props(d.entity);
    return {
      d, newTechniques, newTactics, stories,
      completes: stories.filter((s) => s.working === s.total - 1).map((s) => s.name),
      feeds: feedsOf(catalog, d),
      ...(typeof p.howToImplement === "string" ? { howToImplement: p.howToImplement } : {}),
      ...(typeof p.knownFalsePositives === "string" ? { knownFalsePositives: p.knownFalsePositives } : {}),
    };
  });
  const name = (c: EnableCandidate) => c.d.entity.displayName ?? c.d.entity.name;
  return out.sort((a, b) => b.newTechniques.length - a.newTechniques.length || b.newTactics.length - a.newTactics.length
    || b.completes.length - a.completes.length || b.stories.length - a.stories.length || name(a).localeCompare(name(b)));
}

/** Top-level techniques that enabling these would cover, and that no working detection does. */
export function techniquesGained(candidates: EnableCandidate[]): Set<string> {
  return new Set(candidates.flatMap((c) => c.newTechniques));
}

/** The Navigator's colour for a technique that an enable-ready detection would cover. */
export const ENABLE_READY_COLOUR = "#5b9bd5";

/** A Navigator layer with the techniques enable-ready detections map to, and no working
 * detection does, in blue, and the detections named in each comment. */
export function enableReadyLayer(layer: NavigatorLayer, candidates: EnableCandidate[], attack: AttackData): NavigatorLayer {
  const known = new Set(attack.techniques.map((t) => t.id));
  const by = new Map<string, string[]>();
  for (const c of candidates) {
    for (const t of new Set(c.d.techniques)) {
      if (!known.has(t)) continue;
      by.set(t, [...(by.get(t) ?? []), c.d.entity.displayName ?? c.d.entity.name]);
    }
  }
  const techniques = layer.techniques.map((t) => {
    const names = by.get(t.techniqueID);
    if (!names || t.score > 0) return t;
    return { ...t, color: ENABLE_READY_COLOUR, comment: `Ready once enabled: ${names.join("; ")}. ${t.comment}` };
  });
  return {
    ...layer,
    name: `${layer.name} (with enable-ready detections)`,
    techniques,
    legendItems: [...layer.legendItems, { label: "Covered once the enable-ready detections are switched on", color: ENABLE_READY_COLOUR }],
  };
}
