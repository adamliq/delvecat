/**
 * Readiness by ES analytic story: of each story's detections, how many can fire, how many
 * would once switched on (enable-ready), and how many are blocked; the data the story needs
 * that has none, and the techniques its working detections cover. "Ransomware: 9 of 41
 * working" without counting by hand.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { dataModelCoverage, detectionStatus, detectionsOf, STATE_LABELS, type DetectionStatus } from "./coverage";
import { disabledBlocker, isEnableReady, summariesBlocked } from "./enableNext";
import { anyUpstream } from "./lineage";

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const works = (d: DetectionStatus) => d.state === "ready" || d.state === "conflict";

export const storiesOf = (e: Entity): string[] =>
  Array.isArray(props(e).analyticStories) ? (props(e).analyticStories as unknown[]).filter((s): s is string => typeof s === "string" && !!s) : [];

export type StoryDetectionState = "works" | "enableReady" | "blocked";

export const STORY_STATE_LABELS: Record<StoryDetectionState, string> = {
  works: "Can fire",
  enableReady: "Ready once enabled",
  blocked: "Blocked",
};

export function storyState(catalog: Catalog, d: DetectionStatus): StoryDetectionState {
  return works(d) ? "works" : isEnableReady(catalog, d) ? "enableReady" : "blocked";
}

export interface StoryRow {
  name: string;
  instance: string;
  entity?: Entity;
  category: string[];
  detections: DetectionStatus[];
  total: number;
  works: number;
  enableReady: number;
  blocked: number;
  /** Can fire, of all: 0 to 1. */
  readiness: number;
  /** Data models with no data, and sourcetypes and indexes with no events, that its
   * detections read. */
  missingData: string[];
  /** Top-level techniques its working detections cover, and those of all its detections. */
  techniquesCovered: string[];
  techniques: string[];
}

const FEEDERS = new Set(["host", "input", "source", "forwarder", "deploymentClient", "streamForwarder"]);

/** The data models, sourcetypes and indexes it reads that have no data: upstream through
 * macros, event types and data models too (as ESCU detections mostly reach their data), and
 * only those whose counts were observed (no counts is not "no data"). */
function emptyInputs(catalog: Catalog, d: DetectionStatus, modelHasData: Map<string, boolean>): string[] {
  const out: string[] = [];
  for (const m of d.dataModels) if (modelHasData.get(`${d.entity.instance}|${m}`) === false) out.push(`${m} (data model)`);
  anyUpstream(catalog, d.entity.id, 10, (u) => {
    const o = ((u.properties ?? {}) as { observed?: Record<string, unknown> }).observed ?? {};
    if (u.type === "sourcetype") {
      if (o.eventCount != null && Number(o.eventCount) === 0) out.push(`${u.name} (sourcetype)`);
      return "stop";
    }
    if (u.type === "index") {
      if (o.totalEventCount != null && Number(o.totalEventCount) === 0) out.push(`${u.name} (index)`);
      return false; // the sourcetypes that feed it
    }
    return FEEDERS.has(u.type) ? "stop" : false;
  });
  return out;
}

/** One row per story (per stack: each has its own detections), from the detections given
 * (a stack's, or all), and one for each catalogued story (of ``stack`` when given) that no
 * detection names: none of its detections is here at all. */
export function storyReadiness(catalog: Catalog, detections: DetectionStatus[], stack?: string): StoryRow[] {
  const modelHasData = new Map<string, boolean>();
  for (const m of dataModelCoverage(catalog, detections)) modelHasData.set(`${m.instance}|${m.model}`, m.hasData);
  const rows = new Map<string, StoryRow>();
  for (const d of detections) {
    for (const name of storiesOf(d.entity)) {
      const k = `${d.entity.instance}|${name}`;
      let r = rows.get(k);
      if (!r) {
        const entity = catalog.byId.get(`${d.entity.instance}:analyticStory:${name}`) ?? catalog.findOne(d.entity.instance, "analyticStory", name);
        const cat = entity ? props(entity).category : undefined;
        r = {
          name, instance: d.entity.instance, ...(entity ? { entity } : {}),
          category: Array.isArray(cat) ? cat.filter((c): c is string => typeof c === "string") : typeof cat === "string" ? [cat] : [],
          detections: [], total: 0, works: 0, enableReady: 0, blocked: 0, readiness: 0, missingData: [], techniquesCovered: [], techniques: [],
        };
        rows.set(k, r);
      }
      r.detections.push(d);
    }
  }
  for (const entity of catalog.ofType("analyticStory")) {
    if (stack && entity.instance !== stack) continue;
    const k = `${entity.instance}|${entity.name}`;
    if (rows.has(k)) continue;
    const cat = props(entity).category;
    rows.set(k, {
      name: entity.name, instance: entity.instance, entity,
      category: Array.isArray(cat) ? cat.filter((c): c is string => typeof c === "string") : typeof cat === "string" ? [cat] : [],
      detections: [], total: 0, works: 0, enableReady: 0, blocked: 0, readiness: 0, missingData: [], techniquesCovered: [], techniques: [],
    });
  }
  for (const r of rows.values()) {
    const missing = new Set<string>(), covered = new Set<string>(), all = new Set<string>();
    for (const d of r.detections) {
      const s = storyState(catalog, d);
      r.total++;
      if (s === "works") r.works++; else if (s === "enableReady") r.enableReady++; else r.blocked++;
      for (const t of d.techniques) { all.add(t.split(".")[0]); if (s === "works") covered.add(t.split(".")[0]); }
      if (d.blockers.some((b) => b.state === "noData")) for (const m of emptyInputs(catalog, d, modelHasData)) missing.add(m);
      // Disabled, with an unaccelerated data model it reads only summaries of.
      if (s === "blocked" && d.state === "disabled") {
        const model = summariesBlocked(catalog, d);
        if (model) missing.add(`${model} (data model, not accelerated)`);
      }
      for (const u of d.entity.lineage?.unresolved ?? []) if (u.startsWith("dataModel:")) missing.add(`${u.slice(10)} (data model, not installed)`);
    }
    r.readiness = r.total ? r.works / r.total : 0;
    r.missingData = [...missing].sort();
    r.techniquesCovered = [...covered].sort();
    r.techniques = [...all].sort();
  }
  // Stories with none of their detections here last (their gap is not known).
  return [...rows.values()].sort((a, b) => Number(!a.total) - Number(!b.total) || (b.total - b.works) - (a.total - a.works) || a.readiness - b.readiness || a.name.localeCompare(b.name));
}

export interface StoryDetection {
  entity: Entity;
  status: DetectionStatus;
  state: StoryDetectionState;
  /** What stops it, as Coverage words it (empty when it can fire). */
  blocker?: string;
}

/** The detections of a story page's story, each with its state and first blocker: those that
 * can fire, then the enable-ready, then the blocked. */
export function storyDetections(catalog: Catalog, story: Entity): StoryDetection[] {
  const order: Record<StoryDetectionState, number> = { works: 0, enableReady: 1, blocked: 2 };
  return detectionsOf(catalog)
    .filter((x) => x.instance === story.instance && storiesOf(x).includes(story.name))
    .map((entity) => {
      const status = detectionStatus(catalog, entity);
      const state = storyState(catalog, status);
      const first = status.blockers.find((b) => b.state !== "disabled");
      // A disabled detection blocked by nothing its checks say: what stops it is worked out here.
      const extra = !first && status.state === "disabled" ? disabledBlocker(catalog, status) : undefined;
      const blocker = state === "works" ? undefined : state === "enableReady" ? "Disabled: nothing else stops it"
        : first ? first.message : extra ? `Disabled; also: ${extra}` : status.blockers[0]?.message ?? STATE_LABELS[status.state];
      return { entity, status, state, ...(blocker ? { blocker } : {}) };
    })
    .sort((a, b) => order[a.state] - order[b.state] || (a.entity.displayName ?? a.entity.name).localeCompare(b.entity.displayName ?? b.entity.name));
}
