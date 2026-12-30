/**
 * Data flow: how data is collected (inputs, HEC, DB Connect, Stream, searches writing
 * summaries), routed (transforms, output groups), stored (indexes, with their sourcetypes
 * and volumes) and used (searches, detections, dashboards, data models, UBA, DB outputs).
 * Read from the catalog's links and observed volumes; nothing new is collected.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { dailySeries, type DailySeries } from "./health";
import { perDayOf } from "./perDay";

export { perDayOf };
import { SankeyBuilder, type Sankey } from "./sankey";

import { prop } from "./labels";
import { pipelineRoutes, type PipelineRoute } from "./pipelineRoutes";
export { pipelineRoutes, type PipelineRoute };
const observed = (e: Entity) => (prop<Record<string, unknown>>(e, "observed") ?? {}) as Record<string, unknown>;

export type CollectKind = "files" | "windows" | "hec" | "network" | "scripts" | "addons" | "dbconnect" | "stream" | "summary" | "unknown";
export type UseKind = "detections" | "savedSearches" | "dashboards" | "dataModels" | "adhoc" | "ueba" | "dbOutputs" | "other";

export const COLLECT_LABEL: Record<CollectKind, string> = {
  files: "Files (monitor)",
  windows: "Windows logs and metrics",
  hec: "HTTP Event Collector",
  network: "Network ports (TCP/UDP)",
  scripts: "Scripts",
  addons: "Add-on inputs (APIs, cloud)",
  dbconnect: "DB Connect",
  stream: "Stream",
  summary: "Searches writing results",
  unknown: "Input not known",
};

export const USE_LABEL: Record<UseKind, string> = {
  detections: "Detections",
  savedSearches: "Saved searches and reports",
  dashboards: "Dashboards",
  dataModels: "Data models",
  adhoc: "Ad-hoc searches",
  ueba: "UBA",
  dbOutputs: "DB Connect outputs",
  other: "Other",
};

/** Things that write results to an index (collect, summary indexing, outputs). */
const SEARCHES = new Set(["savedSearch", "correlationSearch", "uebaOutputConnector", "dashboard", "panel", "adhocSearch", "macro", "scheduledView"]);

/** What the collectors of a kind are called. */
export const COLLECT_NOUN: Record<CollectKind, [string, string]> = {
  files: ["input", "inputs"], windows: ["input", "inputs"], hec: ["token", "tokens"], network: ["input", "inputs"],
  scripts: ["input", "inputs"], addons: ["input", "inputs"], dbconnect: ["input", "inputs"], stream: ["stream", "streams"],
  summary: ["search", "searches"], unknown: ["input", "inputs"],
};

const WINDOWS = /^(WinEventLog|XmlWinEventLog|perfmon|WinRegMon|WinHostMon|WinNetMon|WinPrintMon|admon|MonitorNoHandle)$/i;

/** What kind of collection an input is. */
export function collectKind(e: Entity): CollectKind {
  if (e.type === "dbInput") return "dbconnect";
  if (e.type === "streamDefinition") return "stream";
  if (e.type !== "input") return SEARCHES.has(e.type) ? "summary" : "unknown";
  const kind = prop<string>(e, "kind") ?? e.name.split("://")[0].split(":").pop() ?? "";
  if (/^(monitor|batch|fschange|tail)$/i.test(kind)) return "files";
  if (WINDOWS.test(kind)) return "windows";
  if (/^http$/i.test(kind)) return "hec";
  if (/^(tcp|udp|splunktcp|tcp-ssl|splunktcp-ssl)$/i.test(kind)) return "network";
  if (/^(script|powershell|powershell2)$/i.test(kind)) return "scripts";
  if (prop<boolean>(e, "modular")) return "addons";
  return "unknown";
}

const USE_OF: Record<string, UseKind> = {
  correlationSearch: "detections",
  savedSearch: "savedSearches",
  dashboard: "dashboards",
  panel: "dashboards",
  dataModel: "dataModels",
  adhocSearch: "adhoc",
  uebaDataSource: "ueba",
  dbOutput: "dbOutputs",
  spl2Module: "other",
  scheduledView: "dashboards",
  metricAlert: "other",
};

export interface FlowIndex {
  index: Entity;
  /** Average events a day over the last week seen (0 when none were counted): the index's own count. */
  perDay: number;
  /** Events a day the HTTP Event Collector tokens whose default index this is say they indexed
   * (over their own window): shown beside the index's count, never in its place. */
  hecPerDay?: number;
  series: DailySeries | null;
  sourcetypes: { st: Entity; perDay: number; collect: CollectKind }[];
  hosts: number;
  /** Inputs, DB Connect inputs, Stream definitions and searches that write to it. */
  collectors: Map<CollectKind, Entity[]>;
  /** Transforms that send events here (index routing). */
  routedBy: Entity[];
  readers: Map<UseKind, Entity[]>;
  internal: boolean;
  /** Has data nobody reads; read but holds no data; a health check fails; its HEC tokens
   * say they indexed ten times or more what it counts. */
  problems: ("unread" | "empty" | "unhealthy" | "hecMismatch")[];
  /** Another stack's view of this same index (both search one indexer cluster): the index's
   * main row, whose numbers stand for both; this copy is left out of counts and lists. */
  copyOf?: string;
  /** The other stacks' copies of this index on the same cluster (on the main row only). */
  copies?: Entity[];
}

export interface Routing {
  transform: Entity;
  sourcetypes: Entity[];
  /** Where it sends events: indexes, output groups, or the null queue (dropped). */
  toIndexes: Entity[];
  toOutputs: Entity[];
  drops: boolean;
}

export interface DataFlowModel {
  indexes: FlowIndex[];
  forwarders: Entity[];
  /** Hosts by name: the same machine seen from two stacks is one host. */
  hosts: number;
  /** Forwarders by name: the same forwarder sending to two stacks is one machine. */
  forwarderMachines: number;
  /** Of those, Splunk Stream forwarders (not in the forwarding tiers, which follow splunkd). */
  streamForwarders: number;
  outputs: Entity[];
  routing: Routing[];
  pipelines: PipelineRoute[];
}

/**
 * The indexes the overview counts, as the index list shows them by default: internal ones
 * (_internal, _audit…) left out, so "3 indexes read but empty" matches the list it opens.
 */
export function overviewIndexes(model: DataFlowModel): { own: FlowIndex[]; unread: FlowIndex[]; empty: FlowIndex[] } {
  const own = model.indexes.filter((i) => !i.internal && !i.copyOf);
  return {
    own,
    unread: own.filter((i) => i.problems.includes("unread")),
    empty: own.filter((i) => i.problems.includes("empty")),
  };
}

/** Events a day HEC tokens indexed, from their counts over the usage window ("-30d"). With an
 * index name, only the tokens whose default index it is (a token's events are counted once, for
 * the index it writes to unless the event names another; "main" when the token sets none). */
export function hecEventsPerDay(tokens: Entity[], index?: string): number {
  // A token on two stacks searching one cluster is listed twice with the same count (both
  // read the cluster's _introspection): counted once by name, the larger of the two.
  const byName = new Map<string, number>();
  for (const t of tokens) {
    if (index !== undefined && (prop<string>(t, "index") || "main") !== index) continue;
    const u = (t.usage ?? {}) as Record<string, unknown>;
    const events = typeof u.hecEvents === "number" ? u.hecEvents : 0;
    const m = /^-(\d+)([dhm])/.exec(String(u.hecWindow ?? "-30d"));
    const days = m ? Number(m[1]) / (m[2] === "d" ? 1 : m[2] === "h" ? 24 : 1440) : 30;
    if (events > 0 && days > 0) byName.set(t.name, Math.max(byName.get(t.name) ?? 0, events / days));
  }
  let n = 0;
  for (const v of byName.values()) n += v;
  return n;
}

/** The indexer clusters each stack searches, by its search peers' cluster labels. Two stacks
 * that search the same cluster see the same indexes on it. */
export function clustersByStack(catalog: Catalog): Map<string, string> {
  const labels = new Map<string, Set<string>>();
  for (const s of catalog.ofType("splunkServer")) {
    const label = (s.properties as Record<string, unknown> | undefined)?.clusterLabel;
    if (typeof label !== "string" || !label) continue;
    const set = labels.get(s.instance) ?? new Set<string>();
    set.add(label);
    labels.set(s.instance, set);
  }
  return new Map([...labels].map(([i, set]) => [i, [...set].sort().join("+")]));
}

const models = new WeakMap<Catalog, DataFlowModel>();
/** The data flow of a catalog, worked out once (the Data flow and Data size pages share it). */
export function dataFlow(catalog: Catalog): DataFlowModel {
  let m = models.get(catalog);
  if (!m) {
    const steps = flowSteps(catalog);
    let r = steps.next();
    while (!r.done) r = steps.next();
    models.set(catalog, (m = r.value));
  }
  return m;
}

/** The data flow if it has been worked out already. */
export const dataFlowReady = (catalog: Catalog): DataFlowModel | undefined => models.get(catalog);

const building = new WeakMap<Catalog, Promise<DataFlowModel>>();

/** dataFlow, worked out in slices of about 30 ms with the page responding in between (a
 * large catalog has millions of links to walk). */
export function dataFlowInSlices(catalog: Catalog): Promise<DataFlowModel> {
  const done = models.get(catalog);
  if (done) return Promise.resolve(done);
  let running = building.get(catalog);
  if (running) return running;
  running = new Promise<DataFlowModel>((resolve, reject) => {
    const steps = flowSteps(catalog);
    const slice = () => {
      try {
        const until = performance.now() + 30;
        let r = steps.next();
        while (!r.done && performance.now() < until) r = steps.next();
        if (!r.done) { setTimeout(slice, 0); return; }
        // Worked out meanwhile by a caller that could not wait: keep that one.
        const m = models.get(catalog) ?? r.value;
        models.set(catalog, m);
        building.delete(catalog);
        resolve(m);
      } catch (e) {
        building.delete(catalog);
        reject(e);
      }
    };
    setTimeout(slice, 0);
  });
  building.set(catalog, running);
  return running;
}

/** Works out the data flow, pausing (yield) after each slice of sourcetypes and after each
 * index, so it can be run in one go (dataFlow) or a little at a time (dataFlowInSlices). */
function* flowSteps(catalog: Catalog): Generator<void, DataFlowModel> {
  const linked = (out: boolean) => (id: string, type: string) => {
    const es: Entity[] = [];
    catalog.eachLink(id, out, (t, e) => { if (t === type && e) es.push(e); });
    return es;
  };
  const from = linked(true), into = linked(false);
  const uniq = (es: Entity[]) => [...new Map(es.map((e) => [e.id, e])).values()];

  // Readers of a sourcetype count for every index it is in.
  const stReaders = new Map<string, Entity[]>();
  const stCollect = new Map<string, CollectKind>();
  for (const st of catalog.ofType("sourcetype")) {
    // One pass over its links, nothing copied: a sourcetype can be fed by tens of
    // thousands of hosts, and only the first other feeder tells how it is collected.
    const readers: Entity[] = [];
    let first: Entity | undefined;
    catalog.eachLink(st.id, false, (type, r) => {
      if (type === "reads") {
        if (r) readers.push(r);
      } else if (type === "feeds" && !first) {
        // Another sourcetype feeds it when a transform gives its events this name: not how it is collected.
        if (r && r.type !== "host" && r.type !== "source" && r.type !== "sourcetype") first = r;
      }
    });
    stReaders.set(st.id, readers);
    if (first) stCollect.set(st.id, collectKind(first));
    if (stReaders.size % 200 === 0) yield;
  }

  // How many indexes each sourcetype feeds: counted once, not again for every index it is in.
  const stIndexes = new Map<string, number>();
  const indexCount = (st: Entity) => {
    let n = stIndexes.get(st.id);
    if (n === undefined) {
      n = 0;
      catalog.eachLink(st.id, true, (type, e) => { if (type === "feeds" && e?.type === "index") n!++; });
      stIndexes.set(st.id, n);
    }
    return n || 1;
  };

  const indexes: FlowIndex[] = [];
  for (const index of catalog.ofType("index")) {
    const series = dailySeries(index);
    let perDay = perDayOf(series, observed(index).totalEventCount as number | undefined);
    const collectors = new Map<CollectKind, Entity[]>();
    const routedBy: Entity[] = [];
    let hosts = 0;
    const sts: Entity[] = [];
    // What feeds it, then what writes it, read off its links directly: a busy index has tens
    // of thousands of hosts, only counted.
    // The link walk hands over each object: no lookup by id for each of millions of feeds.
    const writes: Entity[] = [];
    const sources: Entity[] = [];
    catalog.eachLink(index.id, false, (type, e) => {
      if (!e) return;
      if (type === "feeds") sources.push(e);
      else if (type === "writes") writes.push(e);
    });
    for (const e of writes) sources.push(e);
    const seenCollector = new Set<string>();
    for (const f of sources) {
      if (f.type === "host") hosts++;
      else if (f.type === "sourcetype") sts.push(f);
      else if (f.type === "transform") routedBy.push(f);
      else if (f.type !== "source" && f.type !== "deploymentApp" && f.type !== "dmPipeline" && f.type !== "dmDestination") {
        const k = collectKind(f);
        // Kept once each, without copying the list for every one (busy indexes have thousands).
        if (seenCollector.has(f.id)) continue;
        seenCollector.add(f.id);
        const list = collectors.get(k);
        if (!list) collectors.set(k, [f]);
        else list.push(f);
      }
    }
    // HEC tokens count what they indexed into their default index: shown beside the index's
    // own count (never in its place); far more than the index holds is a problem of its own.
    const hecPerDay = hecEventsPerDay(collectors.get("hec") ?? [], index.name);
    // Each sourcetype's share of the index's volume: by its events counted there, else even.
    const weight = (st: Entity) => {
      const o = observed(st);
      const byIndex = o.eventsByIndex as Record<string, number> | undefined;
      if (byIndex && index.name in byIndex) return byIndex[index.name];
      return ((o.eventCount as number | undefined) ?? 1) / indexCount(st);
    };
    const weights = new Map<Entity, number>();
    for (const st of sts) if (!weights.has(st)) weights.set(st, weight(st));
    const total = sts.reduce((t, s) => t + weights.get(s)!, 0) || 1;
    const only = collectors.size === 1 ? [...collectors.keys()][0] : undefined;
    const sourcetypes = uniq(sts).map((st) => ({ st, perDay: (perDay * weights.get(st)!) / total, collect: stCollect.get(st.id) ?? only ?? "unknown" }));
    sourcetypes.sort((a, b) => b.perDay - a.perDay);

    const readerSets = new Map<UseKind, Map<string, Entity>>();
    const addReader = (r: Entity) => {
      const k = USE_OF[r.type];
      if (!k) return;
      let m = readerSets.get(k);
      if (!m) readerSets.set(k, (m = new Map()));
      m.set(r.id, r);
    };
    for (const r of into(index.id, "reads")) addReader(r);
    for (const st of sts) for (const r of stReaders.get(st.id) ?? []) addReader(r);
    const readers = new Map<UseKind, Entity[]>([...readerSets].map(([k, m]) => [k, [...m.values()]]));
    const internal = !!prop<boolean>(index, "internal") || index.name.startsWith("_");
    const problems: FlowIndex["problems"] = [];
    if (perDay > 0 && !readers.size && !internal) problems.push("unread");
    if (perDay === 0 && hecPerDay === 0 && readers.size) problems.push("empty");
    if (hecPerDay >= 100 && hecPerDay > Math.max(10, perDay) * 10) problems.push("hecMismatch");
    if (index.health?.status && index.health.status !== "ok") problems.push("unhealthy");
    indexes.push({ index, perDay, ...(hecPerDay > 0 ? { hecPerDay } : {}), series, sourcetypes, hosts, collectors, routedBy, readers, internal, problems });
    yield;
  }
  indexes.sort((a, b) => b.perDay - a.perDay || a.index.name.localeCompare(b.index.name));
  // Stacks searching one indexer cluster see the same indexes: the busiest copy is the row.
  const clusters = clustersByStack(catalog);
  const mainOf = new Map<string, FlowIndex>();
  for (const fi of indexes) {
    const c = clusters.get(fi.index.instance);
    if (!c) continue;
    const k = `${c}|${fi.index.name}`;
    const main = mainOf.get(k);
    if (!main) { mainOf.set(k, fi); continue; }
    fi.copyOf = main.index.id;
    (main.copies ??= []).push(fi.index);
    // What reads the copy reads the shared data: the main row lists every stack's readers.
    for (const [k, rs] of fi.readers) {
      const have = new Map((main.readers.get(k) ?? []).map((r) => [r.id, r]));
      for (const r of rs) have.set(r.id, r);
      main.readers.set(k, [...have.values()]);
    }
    // And everything that collects it on any stack (each stack lists its own HEC tokens).
    for (const [k, cs] of fi.collectors) {
      const have = new Map((main.collectors.get(k) ?? []).map((x) => [x.id, x]));
      for (const x of cs) have.set(x.id, x);
      main.collectors.set(k, [...have.values()]);
    }
    const copyCollect = new Map(fi.sourcetypes.filter((x) => x.collect !== "unknown").map((x) => [x.st.name, x.collect]));
    for (const x of main.sourcetypes) if (x.collect === "unknown" && copyCollect.has(x.st.name)) x.collect = copyCollect.get(x.st.name)!;
    const hec = hecEventsPerDay(main.collectors.get("hec") ?? [], main.index.name);
    if (hec > 0) main.hecPerDay = hec;
    // The flags again, from the merged row (the same rules as for each copy above).
    const hecDay = main.hecPerDay ?? 0;
    const unhealthy = main.problems.includes("unhealthy") || fi.problems.includes("unhealthy");
    main.problems = [];
    if (main.perDay > 0 && !main.readers.size && !main.internal) main.problems.push("unread");
    if (main.perDay === 0 && hecDay === 0 && main.readers.size) main.problems.push("empty");
    if (hecDay >= 100 && hecDay > Math.max(10, main.perDay) * 10) main.problems.push("hecMismatch");
    if (unhealthy) main.problems.push("unhealthy");
  }

  const routing: Routing[] = catalog.ofType("transform")
    .map((t): Routing => {
      const dest = (prop<string>(t, "DEST_KEY") ?? "").toLowerCase();
      const format = (prop<string>(t, "FORMAT") ?? "").toLowerCase();
      return {
        transform: t,
        sourcetypes: into(t.id, "uses").filter((e) => e.type === "sourcetype"),
        toIndexes: from(t.id, "writes").filter((e) => e.type === "index"),
        toOutputs: from(t.id, "writes").filter((e) => e.type === "outputGroup"),
        drops: dest === "queue" && format === "nullqueue",
      };
    })
    .filter((r) => r.toIndexes.length || r.toOutputs.length || r.drops);

  return {
    indexes,
    forwarders: [...catalog.ofType("forwarder"), ...catalog.ofType("streamForwarder")],
    hosts: new Set(catalog.ofType("host").map((h) => h.name.toLowerCase())).size,
    forwarderMachines: new Set([...catalog.ofType("forwarder"), ...catalog.ofType("streamForwarder")].map((f) => f.name.toLowerCase())).size,
    streamForwarders: new Set(catalog.ofType("streamForwarder").map((f) => f.name.toLowerCase())).size,
    outputs: catalog.ofType("outputGroup"),
    routing,
    pipelines: pipelineRoutes(catalog),
  };
}


/** Events a day from how they are collected, through sourcetypes, to indexes and who reads
 * them. An index's volume is split evenly between the kinds of reader it has; data nobody
 * reads ends in "Not read". */
export function flowSankey(indexes: FlowIndex[], withSourcetypes = true): Sankey {
  const columns = withSourcetypes ? ["Collected by", "Sourcetype", "Index", "Read by"] : ["Collected by", "Index", "Read by"];
  const f = new SankeyBuilder(columns, withSourcetypes ? [Infinity, 16, 16, Infinity] : [Infinity, 20, Infinity]);
  for (const ix of indexes) {
    const name = ix.index.name;
    const parts = ix.sourcetypes.length ? ix.sourcetypes : [{ st: undefined, perDay: ix.perDay, collect: (ix.collectors.size === 1 ? [...ix.collectors.keys()][0] : "unknown") as CollectKind }];
    for (const p of parts) {
      if (withSourcetypes) {
        const st = p.st?.name ?? "(sourcetype not known)";
        f.add(0, COLLECT_LABEL[p.collect], st, p.perDay);
        f.add(1, st, name, p.perDay);
      } else f.add(0, COLLECT_LABEL[p.collect], name, p.perDay);
    }
    const kinds = [...ix.readers.keys()];
    const col = withSourcetypes ? 2 : 1;
    if (!kinds.length) f.add(col, name, "Not read", ix.perDay);
    for (const k of kinds) f.add(col, name, USE_LABEL[k], ix.perDay / kinds.length);
  }
  return f.build();
}

export interface Trace {
  upstream: { label: string; items: Entity[] }[];
  downstream: { label: string; items: Entity[] }[];
}

/** What feeds an index, sourcetype or host, and what uses it. */
export function trace(catalog: Catalog, model: DataFlowModel, e: Entity): Trace {
  // Only the relationships of the type asked for: a sourcetype's incoming links are mostly its
  // hosts (hundreds of thousands), walked once per type, not once per question.
  const linked = (out: boolean) => (id: string, type?: string) => {
    const es: Entity[] = [];
    if (type) catalog.eachEdgeOfType(id, out, type, (_x, e) => { if (e) es.push(e); });
    else catalog.eachLink(id, out, (_t, e) => { if (e) es.push(e); });
    return es;
  };
  const into = linked(false), from = linked(true);
  const uniq = (es: Entity[]) => [...new Map(es.map((x) => [x.id, x])).values()];
  const group = (es: Entity[], label: (x: Entity) => string) => {
    const m = new Map<string, Entity[]>();
    for (const x of uniq(es)) {
      const l = label(x);
      const list = m.get(l);
      if (list) list.push(x); else m.set(l, [x]);
    }
    return [...m.entries()].map(([l, items]) => ({ label: l, items })).sort((a, b) => b.items.length - a.items.length);
  };
  const NAMES: Partial<Record<string, string>> = {
    host: "Hosts", sourcetype: "Sourcetypes", index: "Indexes", forwarder: "Forwarders", transform: "Routing transforms",
    outputGroup: "Output groups", tag: "Tags (CIM)", eventtype: "Event types",
    dmPipeline: "Edge and Ingest Processor pipelines", dmDestination: "Pipeline destinations",
    rsyslogDestination: "Files rsyslog writes", rsyslogConfig: "rsyslog configurations",
  };
  const typeName = (x: Entity) => (x.type in USE_OF ? USE_LABEL[USE_OF[x.type]] : NAMES[x.type] ?? COLLECT_LABEL[collectKind(x)]);
  // Where routing sends a sourcetype's events (other indexes, output groups), the CIM
  // tags and event types over it, and the data models those feed.
  const beyond = (st: Entity): Entity[] => {
    const out: Entity[] = [];
    for (const r of model.routing) if (r.sourcetypes.some((x) => x.id === st.id)) out.push(r.transform, ...r.toIndexes, ...r.toOutputs);
    for (const p of model.pipelines) if (p.sourcetypes.some((x) => x.id === st.id)) out.push(p.pipeline, ...p.toIndexes);
    const cim: Entity[] = [];
    // Incoming by type: the sourcetype's other incoming links are its hosts.
    for (const t of ["mapsTo", "reads", "uses"]) catalog.eachEdgeOfType(st.id, false, t, (_x, x) => { if (x && (x.type === "tag" || x.type === "eventtype")) cim.push(x); });
    catalog.eachLink(st.id, true, (_t, x) => { if (x && (x.type === "tag" || x.type === "eventtype")) cim.push(x); });
    out.push(...cim);
    for (const c of cim) {
      catalog.eachLink(c.id, false, (_t, x) => { if (x && x.type === "dataModel") out.push(x); });
      catalog.eachLink(c.id, true, (_t, x) => { if (x && x.type === "dataModel") out.push(x); });
    }
    return out;
  };
  if (e.type === "index") {
    const ix = model.indexes.find((i) => i.index.id === e.id);
    const up = [
      ...into(e.id, "feeds"), ...into(e.id, "writes"),
      ...model.pipelines.filter((p) => p.toIndexes.some((i) => i.id === e.id)).map((p) => p.pipeline),
    ].filter((x) => x.type !== "source");
    const down = ix ? [...ix.readers.values()].flat() : [];
    return { upstream: group(up, typeName), downstream: group(down, typeName) };
  }
  if (e.type === "sourcetype") {
    // Upstream also: a sourcetype whose events a transform renames to this one, a pipeline that sets it.
    // Downstream also: the sourcetypes its events are given at index time.
    const up = [...into(e.id, "feeds"), ...into(e.id, "writes"), ...into(e.id, "uses").filter((x) => x.type === "transform")].filter((x) => x.type !== "source");
    const down = [...from(e.id, "feeds").filter((x) => x.type === "index" || x.type === "sourcetype"), ...into(e.id, "reads"), ...beyond(e)];
    return { upstream: group(up, typeName), downstream: group(down, typeName) };
  }
  if (e.type === "host") {
    const up = into(e.id, "feeds");
    const idx = from(e.id, "feeds").filter((x) => x.type === "index");
    // The sourcetypes it sends (a build's hostSourcetypes part) and what reads them.
    const sts = from(e.id, "feeds").filter((x) => x.type === "sourcetype");
    const down = [
      ...sts,
      ...idx,
      ...sts.flatMap((st) => into(st.id, "reads")),
      ...sts.flatMap(beyond),
      ...idx.flatMap((i) => [...(model.indexes.find((m) => m.index.id === i.id)?.readers.values() ?? [])].flat()),
    ];
    return { upstream: group(up, typeName), downstream: group(down, typeName) };
  }
  return { upstream: group(into(e.id), typeName), downstream: group(from(e.id), typeName) };
}
