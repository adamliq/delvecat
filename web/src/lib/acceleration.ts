/** Data model acceleration: which data models are accelerated, what their summaries hold,
 * and which detections and searches read them (with summariesonly or not). */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { isDetection } from "./coverage";

export type AccelProblem =
  /** Not accelerated, yet a search reads it with summariesonly=true: that search finds nothing. */
  | "needed"
  /** Accelerated, yet nothing in the catalog reads it: the summary costs disk and CPU for nothing. */
  | "unused"
  /** Not accelerated, but a summary is still on disk (left from when it was). */
  | "leftover";

export interface AccelSummary {
  entity: Entity;
  sizeMB?: number;
  completePercent?: number;
  lastBuilt?: string;
  lastAccess?: string;
  accessCount?: number;
}

export interface AccelRow {
  entity: Entity;
  stack: string;
  accelerated: boolean;
  /** How often the summary is brought up to date (acceleration.cron_schedule). */
  cron?: string;
  /** How far back the summary reaches (acceleration.earliest_time, e.g. -30d). */
  earliest?: string;
  summary?: AccelSummary;
  /** Enabled searches of any kind (detections, reports, dashboards) that read it. */
  readers: Entity[];
  /** Enabled detections that read it. */
  detections: Entity[];
  /** Enabled detections that read it with summariesonly=true. */
  detectionsSummariesOnly: Entity[];
  /** Enabled searches of any kind that read it with summariesonly=true. */
  summariesOnly: Entity[];
  problem?: AccelProblem;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);

function summaryOf(e: Entity): AccelSummary {
  const p = props(e);
  return {
    entity: e,
    sizeMB: num(p.sizeMB),
    completePercent: num(p.completePercent),
    lastBuilt: str(p.lastBuilt),
    lastAccess: str(p.lastAccess),
    accessCount: num(p.accessCount),
  };
}

/** One row per data model in the catalog. */
export function accelerationRows(catalog: Catalog): AccelRow[] {
  const models = catalog.ofType("dataModel");
  if (!models.length) return [];
  // Searches naming a data model in summariesonly, by stack and model name, read once: a search
  // can name one the lineage did not link (a macro, a nodename).
  const soByName = new Map<string, Entity[]>();
  for (const e of catalog.entities) {
    for (const m of e.lineage?.summariesOnly ?? []) {
      const k = `${e.instance}\u0000${m}`;
      const list = soByName.get(k);
      if (list) list.push(e);
      else soByName.set(k, [e]);
    }
  }
  // Summaries not linked to their model by an edge, found by the model's name.
  const summariesByName = new Map<string, Entity>();
  for (const s of catalog.ofType("accelerationSummary")) {
    const p = props(s);
    if (p.kind === "dataModel" && typeof p.dataModel === "string") summariesByName.set(`${s.instance}\u0000${p.dataModel}`, s);
  }
  return models.map((m) => {
    const p = props(m);
    const readers = new Map<string, Entity>();
    let summary: Entity | undefined;
    for (const edge of catalog.edgesTo(m.id)) {
      const from = catalog.byId.get(edge.from);
      if (!from) continue;
      if (edge.type === "reads" && !from.disabled) readers.set(from.id, from);
      else if (edge.type === "accelerates" && from.type === "accelerationSummary") summary = from;
    }
    summary ??= summariesByName.get(`${m.instance}\u0000${m.name}`);
    const so = new Map<string, Entity>();
    for (const name of new Set([m.name, m.displayName].filter((n): n is string => !!n))) {
      for (const e of soByName.get(`${m.instance}\u0000${name}`) ?? []) {
        if (e.disabled) continue;
        so.set(e.id, e);
        readers.set(e.id, e);
      }
    }
    const readerList = [...readers.values()];
    const detections = readerList.filter(isDetection);
    const summariesOnly = [...so.values()];
    const accelerated = p.accelerated === true;
    const problem: AccelProblem | undefined =
      !accelerated && summariesOnly.length ? "needed"
        : accelerated && !readerList.length ? "unused"
          : !accelerated && summary ? "leftover"
            : undefined;
    return {
      entity: m,
      stack: m.instance,
      accelerated,
      cron: str(p.accelerationCron),
      earliest: str(p.accelerationEarliest),
      summary: summary ? summaryOf(summary) : undefined,
      readers: readerList,
      detections,
      detectionsSummariesOnly: detections.filter((d) => so.has(d.id)),
      summariesOnly,
      ...(problem ? { problem } : {}),
    };
  });
}

export interface AccelTotals {
  accelerated: number;
  needed: number;
  unused: number;
  leftover: number;
  /** Size of every data model summary in MB (a model's whether accelerated or not). */
  summaryMB: number;
  /** Size of the summaries of unused or left-over models: disk that does nothing. */
  wastedMB: number;
}

export function accelerationTotals(rows: AccelRow[]): AccelTotals {
  const t: AccelTotals = { accelerated: 0, needed: 0, unused: 0, leftover: 0, summaryMB: 0, wastedMB: 0 };
  for (const r of rows) {
    if (r.accelerated) t.accelerated++;
    if (r.problem) t[r.problem]++;
    const mb = r.summary?.sizeMB ?? 0;
    t.summaryMB += mb;
    if (r.problem === "unused" || r.problem === "leftover") t.wastedMB += mb;
  }
  return t;
}

/** Problems first (searches that find nothing, then wasted summaries), then by stack and name. */
const RANK: Record<AccelProblem, number> = { needed: 0, unused: 1, leftover: 2 };
export function sortAccelRows(rows: AccelRow[]): AccelRow[] {
  return [...rows].sort((a, b) =>
    (a.problem ? RANK[a.problem] : 3) - (b.problem ? RANK[b.problem] : 3)
    || a.stack.localeCompare(b.stack)
    || (a.entity.displayName ?? a.entity.name).localeCompare(b.entity.displayName ?? b.entity.name));
}
