/**
 * Detection value of a data source: which detections read the data of an index, sourcetype
 * or host, which ATT&CK techniques they cover, and which techniques no other working
 * detection covers. Built from the lineage and coverage already in the catalog, so an admin
 * weighing a cut to costly data sees what security would lose with it.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { detectionsOf, detectionStatus, isDetection, type DetectionStatus } from "./coverage";
import { flow, impact, narrowing } from "./lineage";
import { inOrder } from "./order";

/** What sends data into an index: the walk up from a detection stops there, as hosts and
 * inputs come by the thousand and an index or sourcetype already answers for them. */
const FEEDERS = new Set(["host", "input", "source", "forwarder", "deploymentClient", "streamForwarder"]);
const SOURCES = new Set(["index", "sourcetype"]);
/** As far as the coverage checks look up (hasData). */
const DEPTH = 10;

const fedMaps = new WeakMap<Catalog, Map<string, Set<string>>>();

/** Index or sourcetype id → the ids of the detections that read its data, found with one
 * walk up from each detection (narrowed by stream, as the lineage view is), once per catalog. */
export function detectionFeeds(catalog: Catalog): Map<string, Set<string>> {
  let map = fedMaps.get(catalog);
  if (map) return map;
  map = new Map();
  const up = flow(catalog).up;
  for (const d of detectionsOf(catalog)) {
    const allow = narrowing(catalog, d.id, "up");
    const seen = new Set([d.id]);
    let frontier = [d.id];
    for (let depth = 1; depth <= DEPTH && frontier.length; depth++) {
      const next: string[] = [];
      for (const from of frontier) {
        up.each(from, (to) => {
          if (seen.has(to) || (allow && !allow(from, to))) return;
          seen.add(to);
          const e = catalog.byId.get(to);
          if (!e || FEEDERS.has(e.type)) return;
          if (SOURCES.has(e.type)) {
            let set = map!.get(to);
            if (!set) map!.set(to, (set = new Set()));
            set.add(d.id);
          }
          next.push(to);
        });
      }
      frontier = next;
    }
  }
  fedMaps.set(catalog, map);
  return map;
}

/** Can fire, or fired though a check says it cannot: the same rule Coverage counts a
 * technique covered by. */
const works = (d: DetectionStatus) => d.state === "ready" || d.state === "conflict";
const topOf = (t: string) => t.toUpperCase().split(".")[0];

export interface DetectionValue {
  /** Detections reading this data, those that can fire first. */
  detections: DetectionStatus[];
  /** Top-level ATT&CK techniques the working ones cover. */
  techniques: string[];
  /** Of those, the techniques that every working detection covering them on a stack reads
   * this data for: without it, nothing left on that stack detects them. */
  onlyHere: string[];
}

/** The detection value of an index, sourcetype or host. A host's is found by walking down
 * from it (one host at a time); an index's or sourcetype's from the map above. */
export function detectionValue(catalog: Catalog, e: Entity): DetectionValue {
  let ids: Set<string>;
  if (SOURCES.has(e.type)) ids = detectionFeeds(catalog).get(e.id) ?? new Set();
  else ids = new Set(impact(catalog, e.id, DEPTH).filter(isDetection).map((x) => x.id));
  const detections = [...ids].map((id) => catalog.byId.get(id)).filter((x): x is Entity => !!x)
    .map((x) => detectionStatus(catalog, x))
    .sort((a, b) => Number(works(b)) - Number(works(a)) || inOrder(a.entity.displayName ?? a.entity.name, b.entity.displayName ?? b.entity.name));
  const techniques = new Set<string>();
  // Stack | technique, for the working detections reading this data.
  const covered = new Set<string>();
  for (const d of detections) {
    if (!works(d)) continue;
    for (const t of d.techniques) { techniques.add(topOf(t)); covered.add(`${d.entity.instance}|${topOf(t)}`); }
  }
  const onlyHere = new Set<string>();
  if (covered.size) {
    // A technique another working detection of the same stack covers stays covered there;
    // detections of another stack do not cover this one's.
    const elsewhere = new Set<string>();
    for (const x of detectionsOf(catalog)) {
      if (ids.has(x.id)) continue;
      const s = detectionStatus(catalog, x);
      if (works(s)) for (const t of s.techniques) elsewhere.add(`${x.instance}|${topOf(t)}`);
    }
    for (const k of covered) if (!elsewhere.has(k)) onlyHere.add(k.slice(k.indexOf("|") + 1));
  }
  return { detections, techniques: [...techniques].sort(), onlyHere: [...onlyHere].sort() };
}

/** How many detections that can fire read an index's or sourcetype's data (Data size). */
export function workingDetectionsFed(catalog: Catalog, id: string): number {
  let n = 0;
  for (const d of detectionFeeds(catalog).get(id) ?? []) {
    const e = catalog.byId.get(d);
    if (e && works(detectionStatus(catalog, e))) n++;
  }
  return n;
}
