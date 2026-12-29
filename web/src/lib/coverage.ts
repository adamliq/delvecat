import type { Entity } from "../generated/catalog";
import { staticBase } from "./splunkSource";
import type { Catalog } from "./catalog";
import { anyUpstream } from "./lineage";
import { inOrder } from "./order";

export interface AttackData {
  version?: string;
  attribution: string;
  tactics: { id: string; shortname: string; name: string }[];
  techniques: { id: string; name: string; tactics: string[]; parent?: string }[];
}

export type DetectionState = "ready" | "disabled" | "broken" | "noData" | "failing" | "muted" | "conflict";

export const STATE_LABELS: Record<DetectionState, string> = {
  ready: "Can fire",
  disabled: "Disabled",
  broken: "Broken reference",
  noData: "No data feeding it",
  failing: "Health says it cannot fire",
  muted: "Muted by a suppression",
  conflict: "Fired, though checks say it cannot",
};

/** Health findings that mean a detection finds nothing or does not run, whatever its lineage
 * says: the same verdict on Coverage as on the Health page. The value is the severity needed
 * (any: warning or critical). */
const BLOCKING_CHECKS: Record<string, "critical" | "any"> = {
  blindSearch: "critical",
  ownerCannotSearch: "critical",
  summariesOnlyUnaccelerated: "critical",
  notRunning: "any",
  failed: "critical",
  lookupErrors: "critical",
  // Its ESCU filter macro drops every result (search NOT *, where false()).
  filterDropsAll: "critical",
};

export interface DetectionStatus {
  entity: Entity;
  state: DetectionState;
  techniques: string[];
  dataModels: string[];
  /** For "failing": the Health findings that stop it, as the Health page words them. */
  reasons?: { check: string; message: string }[];
  /** Everything that stops it, first the one its state names (a disabled detection can also
   * have no data and a broken reference). */
  blockers: { state: Exclude<DetectionState, "ready" | "conflict">; message: string }[];
  /** Suppressions in force that hide its findings: whole (all of them) or partly. */
  mutedBy: { entity: Entity; whole: boolean; end?: string }[];
  /** Its own usage: when it last fired and what it made in the usage window. */
  lastFired?: string;
  fired?: number;
  riskEvents?: number;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const observed = (e: Entity) => (props(e).observed ?? {}) as Record<string, unknown>;

export function isDetection(e: Entity): boolean {
  return e.type === "correlationSearch" || (Array.isArray(props(e).mitreAttack) && (props(e).mitreAttack as unknown[]).length > 0);
}

const FEEDERS = new Set(["host", "input", "source", "forwarder", "deploymentClient", "streamForwarder"]);

/** The catalog's detections, found once per catalog (a full scan of a large catalog takes
 * tens of milliseconds, and several pages ask). */
const detectionLists = new WeakMap<Catalog, Entity[]>();
export function detectionsOf(catalog: Catalog): Entity[] {
  let list = detectionLists.get(catalog);
  if (!list) detectionLists.set(catalog, (list = catalog.entities.filter(isDetection)));
  return list;
}

/** Does real data flow into this detection (an upstream index or sourcetype with events)?
 * An index with a measured count is the answer for what is behind it: an empty risk index
 * is not filled by the busy indexes its risk rules read. */
function hasData(catalog: Catalog, e: Entity): boolean {
  return anyUpstream(catalog, e.id, 10, (u) => {
    const o = observed(u);
    if (u.type === "index") {
      if (o.totalEventCount === undefined || o.totalEventCount === null) return false;
      if (Number(o.totalEventCount) > 0) return true;
      // Measured empty. An index searches write into (risk, notable, a summary) is not
      // filled by what those searches read: stop there. Any other may only be defined here
      // (a search head's own indexes.conf), with its data on the indexers: look further up.
      let written = false;
      catalog.eachEdgeOfType(u.id, false, "writes", () => { written = true; return false; });
      if (written) return "stop";
      // A sourcetype that counts its events by index answers for this index alone: its
      // events in other indexes do not fill this one.
      let here: boolean | undefined;
      catalog.eachEdgeOfType(u.id, false, "feeds", (_x, s) => {
        const by = s?.type === "sourcetype" ? observed(s).eventsByIndex as Record<string, unknown> | undefined : undefined;
        if (!by || typeof by !== "object") return;
        if (Number(by[u.name] ?? 0) > 0) { here = true; return false; }
        here = false;
      });
      return here === undefined ? false : here || "stop";
    }
    // Indexes and sourcetypes decide it: what sends them data (hosts by the thousand,
    // inputs, sources) adds nothing but walking.
    if (FEEDERS.has(u.type)) return "stop";
    if (u.type === "sourcetype") return Number(o.eventCount ?? 0) > 0;
    return false;
  });
}

/** ES suppressions in force on a detection's stack that name it. */
function suppressionsOf(catalog: Catalog, e: Entity): DetectionStatus["mutedBy"] {
  const now = Date.parse(catalog.bundle.generatedAt);
  const out: DetectionStatus["mutedBy"] = [];
  for (const s of catalog.ofType("esSuppression")) {
    if (s.instance !== e.instance || s.disabled) continue;
    const p = props(s) as { detections?: string[]; start?: string; end?: string; wholeDetection?: boolean };
    if (!p.detections?.includes(e.name)) continue;
    if (p.end && Date.parse(p.end) <= now) continue;
    if (p.start && Date.parse(p.start) > now) continue;
    out.push({ entity: s, whole: !!p.wholeDetection, ...(p.end ? { end: p.end } : {}) });
  }
  return out;
}

const statusCache = new WeakMap<Catalog, Map<string, DetectionStatus>>();

/** Whether a detection can fire, cached per catalog (Home and Coverage both ask). */
export function detectionStatus(catalog: Catalog, e: Entity): DetectionStatus {
  let cache = statusCache.get(catalog);
  if (!cache) statusCache.set(catalog, (cache = new Map()));
  const hit = cache.get(e.id);
  if (hit) return hit;
  const s = computeStatus(catalog, e);
  cache.set(e.id, s);
  return s;
}

function computeStatus(catalog: Catalog, e: Entity): DetectionStatus {
  const techniques = ((props(e).mitreAttack ?? []) as string[]).map((t) => t.toUpperCase());
  const dataModels = catalog.edgesFrom(e.id)
    .filter((x) => x.type === "reads" && catalog.byId.get(x.to)?.type === "dataModel")
    .map((x) => catalog.byId.get(x.to)!.name);
  for (const u of e.lineage?.unresolved ?? []) if (u.startsWith("dataModel:")) dataModels.push(u.slice(10));
  const checks = (e.health?.checks ?? []) as { check: string; status: string; message?: string }[];
  const reasons = checks
    .filter((c) => BLOCKING_CHECKS[c.check] && (BLOCKING_CHECKS[c.check] === "any" || c.status === "critical"))
    .map((c) => ({ check: c.check, message: c.message ?? "" }));
  const mutedBy = suppressionsOf(catalog, e);
  const blockers: DetectionStatus["blockers"] = [];
  if (e.disabled) blockers.push({ state: "disabled", message: "Disabled" });
  if (e.lineage?.unresolved?.length) blockers.push({ state: "broken", message: `Refers to what is not there: ${e.lineage.unresolved.join(", ")}` });
  if (!hasData(catalog, e)) blockers.push({ state: "noData", message: "No index or sourcetype with events feeds it" });
  for (const r of reasons) blockers.push({ state: "failing", message: r.message });
  for (const m of mutedBy) if (m.whole) blockers.push({ state: "muted", message: `Muted by ${m.entity.name}${m.end ? ` until ${m.end.slice(0, 10)}` : ""}` });
  const u = (e.usage ?? {}) as { alertFires?: number; riskEvents?: number; lastFired?: string; lastRisk?: string };
  const fired = u.alertFires || undefined, riskEvents = u.riskEvents || undefined;
  let state = (blockers[0]?.state ?? "ready") as DetectionState;
  // It fired or made risk events in the window, yet a check (not its own switch) says it
  // cannot: the evidence disagrees, and someone should look.
  // A failing check covers the last day only: a firing weeks ago does not contradict it.
  const built = Date.parse(catalog.bundle.generatedAt);
  // Risk rules record their last risk event, not a firing: either one is evidence.
  const latest = Math.max(...[u.lastFired, u.lastRisk].map((t) => (t ? Date.parse(t) : 0) || 0));
  const firedLately = latest > 0 && built - latest <= 2 * 86400000;
  const evidence = state === "failing" ? firedLately : !!(fired || riskEvents);
  if (state !== "ready" && state !== "disabled" && state !== "muted" && evidence) state = "conflict";
  return {
    entity: e, state, techniques, dataModels, blockers, mutedBy,
    ...(reasons.length && state === "failing" ? { reasons } : {}),
    ...(u.lastFired ? { lastFired: u.lastFired } : {}),
    ...(fired ? { fired } : {}),
    ...(riskEvents ? { riskEvents } : {}),
  };
}

export type CellState = "covered" | "weak" | "none";

export interface TechniqueCell {
  id: string;
  name: string;
  state: CellState;
  detections: DetectionStatus[];
  subtechniques: number;
  /** Mapped itself (not only through sub-techniques) by a detection that can fire. */
  direct: boolean;
  /** Its sub-techniques a detection that can fire maps to. */
  subsCovered: string[];
  /** The stacks with a detection that can fire on it, and those with any detection. */
  stacksCovered: string[];
  stacks: string[];
}

export interface Coverage {
  detections: DetectionStatus[];
  columns: { tactic: AttackData["tactics"][number]; cells: TechniqueCell[] }[];
  topLevelTotal: number;
  topLevelCovered: number;
  topLevelWeak: number;
  unknownTechniques: string[];
}

/** ATT&CK coverage: a top-level technique is covered when a detection that can fire (or fired)
 * maps
 * to it or to one of its sub-techniques; weak when detections exist but none can fire. */
export function coverage(catalog: Catalog, attack: AttackData, stack?: string): Coverage {
  const detections = detectionsOf(catalog).filter((e) => !stack || e.instance === stack).map((e) => detectionStatus(catalog, e));
  const known = new Set(attack.techniques.map((t) => t.id));
  const byTop = new Map<string, DetectionStatus[]>();
  const unknown = new Set<string>();
  for (const d of detections) {
    for (const t of d.techniques) {
      if (!known.has(t)) unknown.add(t);
      const top = t.split(".")[0];
      const list = byTop.get(top) ?? [];
      if (!list.includes(d)) list.push(d);
      byTop.set(top, list);
    }
  }
  const subCount = new Map<string, number>();
  for (const t of attack.techniques) if (t.parent) subCount.set(t.parent, (subCount.get(t.parent) ?? 0) + 1);
  const cellFor = (t: AttackData["techniques"][number]): TechniqueCell => {
    const ds = byTop.get(t.id) ?? [];
    // A detection that fired in the window covers its technique, whatever the checks say.
    const fires = ds.filter((d) => d.state === "ready" || d.state === "conflict");
    const state: CellState = fires.length ? "covered" : ds.length ? "weak" : "none";
    const subs = new Set<string>();
    let direct = false;
    for (const d of fires) for (const x of d.techniques) { if (x === t.id) direct = true; else if (x.startsWith(`${t.id}.`)) subs.add(x); }
    return {
      id: t.id, name: t.name, state, detections: ds, subtechniques: subCount.get(t.id) ?? 0,
      direct, subsCovered: [...subs].sort(),
      stacksCovered: [...new Set(fires.map((d) => d.entity.instance))].sort(),
      stacks: [...new Set(ds.map((d) => d.entity.instance))].sort(),
    };
  };
  const top = attack.techniques.filter((t) => !t.parent);
  const cells = new Map(top.map((t) => [t.id, cellFor(t)]));
  const columns = attack.tactics.map((tactic) => ({
    tactic,
    cells: top.filter((t) => t.tactics.includes(tactic.shortname)).map((t) => cells.get(t.id)!)
      .sort((a, b) => inOrder(a.name, b.name)),
  }));
  const all = [...cells.values()];
  return {
    detections,
    columns,
    topLevelTotal: all.length,
    topLevelCovered: all.filter((c) => c.state === "covered").length,
    topLevelWeak: all.filter((c) => c.state === "weak").length,
    unknownTechniques: [...unknown].sort(),
  };
}

export interface DataModelCoverage {
  /** The data model's name; with its stack's, "Authentication (Prod)", when the rows are of several stacks. */
  name: string;
  /** The data model's name as detections name it. */
  model: string;
  /** The stack (instance id) of the detections that use it. */
  instance: string;
  entity?: Entity;
  accelerated: boolean;
  hasData: boolean;
  detections: DetectionStatus[];
}

/** CIM data models that detections depend on, and whether data reaches them: one row per
 * stack, as each stack has its own (accelerated or not, with data or not). */
export function dataModelCoverage(catalog: Catalog, detections: DetectionStatus[]): DataModelCoverage[] {
  const rows = new Map<string, DataModelCoverage>();
  for (const d of detections) {
    for (const model of new Set(d.dataModels)) {
      const instance = d.entity.instance;
      const key = `${instance}\u0000${model}`;
      let row = rows.get(key);
      if (!row) {
        const entity = catalog.findOne(instance, "dataModel", model);
        row = {
          name: model,
          model,
          instance,
          entity,
          accelerated: Boolean(entity && props(entity).accelerated),
          hasData: Boolean(entity && hasData(catalog, entity)),
          detections: [],
        };
        rows.set(key, row);
      }
      row.detections.push(d);
    }
  }
  const stacks = new Set([...rows.values()].map((r) => r.instance));
  const stackName = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  if (stacks.size > 1) for (const r of rows.values()) r.name = `${r.model} (${stackName(r.instance)})`;
  return [...rows.values()].sort((a, b) => (a.model < b.model ? -1 : a.model > b.model ? 1 : 0) || inOrder(a.name, b.name));
}

let attackPromise: Promise<AttackData> | undefined;

/** The ATT&CK reference data, fetched and parsed once per page load (it is large); a failed
 * load is forgotten, so the next visit tries again. */
export function loadAttack(): Promise<AttackData> {
  if (!attackPromise) {
    attackPromise = (async () => {
      const resp = await fetch(`${staticBase()}reference/attack-enterprise.json`);
      if (!resp.ok) throw new Error(`Could not load ATT&CK reference data (HTTP ${resp.status}).`);
      return (await resp.json()) as AttackData;
    })();
    attackPromise.catch(() => { attackPromise = undefined; });
  }
  return attackPromise;
}

/**
 * For tests.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function resetAttackCache() { attackPromise = undefined; }
