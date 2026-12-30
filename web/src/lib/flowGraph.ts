/**
 * The data flow as a graph to explore one hop at a time: where data is collected (hosts,
 * forwarders, inputs), routed (transforms, output groups, Edge and Ingest Processor
 * pipelines), stored (sourcetypes, indexes) and used (searches, detections, dashboards, data
 * models, UBA, DB outputs). Built from
 * the catalog's own links and the forwarders' hops; nothing new is collected.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { GraphModel } from "./graphModel";
import { pipelineRoutes } from "./pipelineRoutes";

export type Stage = "collect" | "route" | "store" | "use";

const STAGE: Record<string, Stage> = {
  host: "collect", forwarder: "collect", deploymentClient: "collect", streamForwarder: "collect",
  // Azure diagnostic settings imported on the Build page: what Event Hub inputs collect.
  azureDiagnosticSetting: "collect", azureDiagnosticCategory: "collect", azureEventHub: "collect",
  input: "collect", dbInput: "collect", streamDefinition: "collect", deploymentApp: "collect",
  // The files an rsyslog server writes, which monitor inputs read.
  rsyslogDestination: "collect",
  transform: "route", outputGroup: "route", dmPipeline: "route", dmDestination: "route",
  sourcetype: "store", index: "store",
  savedSearch: "use", correlationSearch: "use", dashboard: "use", dataModel: "use", adhocSearch: "use",
  uebaDataSource: "use", dbOutput: "use", uebaOutputConnector: "use",
  // Streaming metric alerts read metric indexes.
  metricAlert: "use",
};
/** Links that carry or use data (not "contains", "memberOf" and the like). */
const FLOW_EDGES = new Set(["feeds", "reads", "writes", "uses", "deploys"]);

export const stageOf = (e: Entity): Stage | undefined => STAGE[e.type];

export interface GraphLink { source: string; target: string; kind: string }

/** Neighbours of an object in the data flow, by link, both ways. */
export function flowNeighbours(catalog: Catalog, id: string): { entity: Entity; link: GraphLink }[] {
  const out: { entity: Entity; link: GraphLink }[] = [];
  const seen = new Set<string>();
  const add = (e: Entity | undefined, link: GraphLink) => {
    if (!e || !STAGE[e.type] || e.id === id) return;
    const key = `${link.source}>${link.target}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ entity: e, link });
  };
  for (const x of catalog.edgesFrom(id)) if (FLOW_EDGES.has(x.type)) add(catalog.byId.get(x.to), { source: id, target: x.to, kind: x.type, ...(x.origin === "inferred" ? { inferred: true } : {}) });
  for (const x of catalog.edgesTo(id)) if (FLOW_EDGES.has(x.type)) add(catalog.byId.get(x.from), { source: x.from, target: id, kind: x.type, ...(x.origin === "inferred" ? { inferred: true } : {}) });
  const self = catalog.byId.get(id);
  // Pipelines: the indexes their events land in (inferred from their SPL2 or what they read).
  if (self?.type === "dmPipeline" || self?.type === "index") {
    for (const p of pipelineRoutes(catalog)) {
      if (p.pipeline.id === id) for (const ix of p.toIndexes) add(ix, { source: id, target: ix.id, kind: "sends to", inferred: true } as GraphLink);
      else if (p.toIndexes.some((ix) => ix.id === id)) add(p.pipeline, { source: p.pipeline.id, target: id, kind: "sends to", inferred: true } as GraphLink);
    }
  }
  // Forwarders: who sent to whom (the receivers' metrics), by name.
  if (self?.type === "forwarder") {
    const byName = forwarderNames(catalog);
    for (const r of ((self.properties as Record<string, unknown> | undefined)?.receivers as { host: string }[] | undefined) ?? []) {
      const to = byName.get(r.host.toLowerCase()) ?? byName.get(r.host.toLowerCase().split(".")[0]);
      if (to) add(to, { source: id, target: to.id, kind: "sends to" });
    }
    const name = self.name.toLowerCase();
    for (const f of catalog.ofType("forwarder")) {
      const rs = ((f.properties as Record<string, unknown> | undefined)?.receivers as { host: string }[] | undefined) ?? [];
      if (rs.some((r) => r.host.toLowerCase() === name || r.host.toLowerCase().split(".")[0] === name.split(".")[0])) add(f, { source: f.id, target: id, kind: "sends to" });
    }
  }
  return out;
}

const names = new WeakMap<Catalog, Map<string, Entity>>();
function forwarderNames(catalog: Catalog): Map<string, Entity> {
  let m = names.get(catalog);
  if (!m) {
    m = new Map();
    for (const f of catalog.ofType("forwarder")) {
      m.set(f.name.toLowerCase(), f);
      m.set(f.name.toLowerCase().split(".")[0], f);
    }
    names.set(catalog, m);
  }
  return m;
}

/** How big a node is drawn: an index or sourcetype by its events a day, others alike. */
export function weightOf(e: Entity): number {
  const o = ((e.properties as Record<string, unknown> | undefined)?.observed ?? {}) as Record<string, unknown>;
  const daily = (o.dailyEvents as { counts?: number[] } | undefined)?.counts;
  if (daily?.length) return daily.slice(-7).reduce((a, b) => a + b, 0) / Math.min(7, daily.length);
  if (typeof o.eventCount === "number") return o.eventCount / 7;
  if (typeof o.kbReceived24h === "number") return o.kbReceived24h;
  return 0;
}

/**
 * Neighbours in groups by type: a type with more than `max` of them is one bundle.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function bloom(catalog: Catalog, id: string, max = 12) {
  const all = flowNeighbours(catalog, id);
  const byType = new Map<string, { entity: Entity; link: GraphLink }[]>();
  for (const n of all) byType.set(n.entity.type, [...(byType.get(n.entity.type) ?? []), n]);
  const single: { entity: Entity; link: GraphLink }[] = [];
  const bundles: { type: string; items: { entity: Entity; link: GraphLink }[] }[] = [];
  for (const [type, items] of byType) {
    if (items.length > max) bundles.push({ type, items: items.sort((a, b) => weightOf(b.entity) - weightOf(a.entity)) });
    else single.push(...items);
  }
  return { single, bundles };
}

/** How much passes through it a day, in words: events for indexes and sourcetypes, data
 * received for a forwarder. */
export function weightText(e: Entity): string | undefined {
  const w = weightOf(e);
  if (!w) return undefined;
  const o = ((e.properties as Record<string, unknown> | undefined)?.observed ?? {}) as Record<string, unknown>;
  if (typeof o.kbReceived24h === "number" && !o.dailyEvents && typeof o.eventCount !== "number") {
    const kb = o.kbReceived24h;
    return `${kb >= 1048576 ? `${(kb / 1048576).toFixed(1)} GB` : kb >= 1024 ? `${(kb / 1024).toFixed(1)} MB` : `${Math.round(kb)} KB`} received a day`;
  }
  return `${new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 }).format(w < 1000 ? Math.round(w) : w)} events a day`;
}

/** A good first object: the index with the most events a day (else any data flow object). */
export function startObject(catalog: Catalog): Entity | undefined {
  const ix = catalog.ofType("index").filter((e) => !e.name.startsWith("_"));
  return ix.sort((a, b) => weightOf(b) - weightOf(a))[0] ?? catalog.ofType("sourcetype")[0] ?? catalog.entities.find((e) => STAGE[e.type]);
}

/** Objects someone can start from, for the search box. */
export function startable(catalog: Catalog, q: string, limit = 10): Entity[] {
  const t = q.trim().toLowerCase();
  if (t.length < 2) return [];
  const out: Entity[] = [];
  for (const e of catalog.entities) {
    if (!STAGE[e.type]) continue;
    if ((e.displayName ?? e.name).toLowerCase().includes(t)) out.push(e);
    if (out.length >= limit * 4) break;
  }
  const order: Stage[] = ["store", "collect", "route", "use"];
  return out.sort((a, b) => order.indexOf(STAGE[a.type]) - order.indexOf(STAGE[b.type]) || (a.displayName ?? a.name).length - (b.displayName ?? b.name).length).slice(0, limit);
}

/** The data flow as a graph model: collected, routed, stored, used. */
export const FLOW_MODEL: GraphModel = {
  name: "Data flow",
  stages: [
    { id: "collect", label: "Collected", x: 0.15 },
    { id: "route", label: "Routed", x: 0.38 },
    { id: "store", label: "Stored", x: 0.58 },
    { id: "use", label: "Used", x: 0.85 },
  ],
  sizedStage: "store",
  sizeText: "stores (indexes, sourcetypes): events a day (log scale, full size at 100 million)",
  sizeRef: 1e8,
  stageOf,
  neighbours: flowNeighbours,
  startObject,
  startable,
  weightOf,
  weightText,
  reversed: (kind) => kind === "reads",
  arrowText: "a link, the way the data goes",
  searchHint: "Start from an index, sourcetype, host, input, search…",
  sizeFilter: { label: "Smallest indexes and sourcetypes shown", any: "Any volume", values: [1e3, 1e5, 1e6, 1e7], option: (v) => `Stores with ${v}+ a day` },
};
