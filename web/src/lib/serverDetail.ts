/**
 * What the catalog says about one server beyond its own objects: the indexes, searches, apps,
 * summaries, users and tokens of the stacks built on it, what sends data to it and where it
 * sends, what its deployment server hands out, and what changed since the build before.
 * Everything here is read from objects the catalog already holds; nothing is fetched.
 */
import type { Catalog } from "./catalog";
import type { ChangeSummary, Entity } from "../generated/catalog";
import type { DailySeries } from "./health";
import { isScheduledSearch } from "./schedulerLoad";
import { num, observed, props, str, type ServerRow } from "./servers";

/** Objects of one type that belong to the stacks built on the server (a deployment server's
 * copies for its clients left out: those run elsewhere). */
export function ofBuilt(catalog: Catalog, row: ServerRow, type: string): Entity[] {
  const here = new Set(row.built.map((i) => i.id));
  if (!here.size) return [];
  // Two stacks built on one machine (a search head and its deployment server) can both list
  // the same app or user: each once, from the first stack that lists it.
  const order = row.built.map((i) => i.id);
  const seen = new Set<string>();
  return catalog.ofType(type as Entity["type"])
    .filter((e) => e.instance !== undefined && here.has(e.instance) && props(e).deploymentApp === undefined)
    .sort((a, b) => order.indexOf(a.instance!) - order.indexOf(b.instance!))
    .filter((e) => !seen.has(e.name) && Boolean(seen.add(e.name)));
}

const usage = (e: Entity) => (e.usage ?? {}) as Record<string, unknown>;

// ---- Indexes ----

export interface IndexStat {
  index: Entity;
  sizeMB?: number;
  events?: number;
  retentionDays?: number;
  maxSizeMB?: number;
  licenceMBPerDay?: number;
  /** Retention is Splunk's default (frozenTimePeriodInSecs = 188697600, about 6 years). */
  retentionDefault: boolean;
  /** Share of its size cap (maxTotalDataSizeMB) in use. */
  capUsed?: number;
  /** Days until the size cap is reached at today's license volume (disk ≈ half the raw
   * volume, Splunk's rule of thumb), when that comes before its retention. */
  capFirstDays?: number;
  /** Nothing arrived in the days the build counted (all zero), or it holds no events. */
  empty: boolean;
}

const DEFAULT_FROZEN_SECS = 188_697_600;
/** What an index takes on disk for each MB of license (raw) volume: Splunk's rule of thumb. */
const DISK_SHARE = 0.5;
/** Splunk's own indexes that are normally empty: not worth a "receiving nothing". */
export const QUIET_INDEXES = new Set(["history", "splunklogger"]);

export function indexStats(catalog: Catalog, row: ServerRow): IndexStat[] {
  return ofBuilt(catalog, row, "index").map((e) => {
    const p = props(e), o = observed(e);
    const daily = o.dailyEvents as DailySeries | undefined;
    const events = num(o.totalEventCount);
    const empty = events === 0 || (events === undefined && daily !== undefined && daily.counts.every((c) => !c));
    const sizeMB = num(o.currentDBSizeMB), maxSizeMB = num(p.maxTotalDataSizeMB), retentionDays = num(p.retentionDays);
    const licenceMBPerDay = num(o.licenseMBPerDay);
    const left = maxSizeMB !== undefined && licenceMBPerDay ? (maxSizeMB - (sizeMB ?? 0)) / (licenceMBPerDay * DISK_SHARE) : undefined;
    return {
      index: e, sizeMB, events, retentionDays, maxSizeMB, licenceMBPerDay, empty,
      retentionDefault: num(p.frozenTimePeriodInSecs) === DEFAULT_FROZEN_SECS,
      capUsed: maxSizeMB && sizeMB !== undefined ? sizeMB / maxSizeMB : undefined,
      capFirstDays: left !== undefined && retentionDays !== undefined && left < retentionDays ? Math.max(0, left) : undefined,
    };
  }).sort((a, b) => (b.sizeMB ?? -1) - (a.sizeMB ?? -1) || (b.events ?? -1) - (a.events ?? -1) || a.index.name.localeCompare(b.index.name));
}

// ---- Data flow ----

export interface Sender { entity: Entity; kind: string; kbReceived24h?: number }

/** Forwarders and Stream forwarders the stacks built here received data from, once each. */
export function sendersTo(catalog: Catalog, row: ServerRow): Sender[] {
  const seen = new Map<string, Sender>();
  for (const type of ["forwarder", "streamForwarder"]) {
    for (const e of ofBuilt(catalog, row, type)) {
      const name = (e.displayName ?? e.name).toLowerCase();
      if (name === row.name.toLowerCase()) continue;
      const kb = num(observed(e).kbReceived24h);
      const prev = seen.get(name);
      if (!prev) seen.set(name, { entity: e, kind: type === "forwarder" ? "Forwarder" : "Stream forwarder", kbReceived24h: kb });
      else if (kb !== undefined) prev.kbReceived24h = Math.max(prev.kbReceived24h ?? 0, kb);
    }
  }
  return [...seen.values()].sort((a, b) => (b.kbReceived24h ?? -1) - (a.kbReceived24h ?? -1) || a.entity.name.localeCompare(b.entity.name));
}

/** Where it sends: its output groups, the default ones first, with what each says of SSL and acknowledgement. */
export function outputsOf(catalog: Catalog, row: ServerRow): Entity[] {
  return ofBuilt(catalog, row, "outputGroup").sort((a, b) => Number(props(b).default === true) - Number(props(a).default === true) || a.name.localeCompare(b.name));
}

export function outputText(e: Entity): string {
  const p = props(e);
  const kind = str(p.kind) ?? "";
  const where = Array.isArray(p.servers) ? (p.servers as string[]).join(", ")
    : str(p.indexerDiscovery) ? `indexer discovery (${p.indexerDiscovery})` : str(p.uri) ?? str(p.path) ?? "";
  const flags = [
    p.default === true && "default",
    p.ssl === true && "SSL",
    p.useAck === true && "acknowledged",
    p.compressed === true && "compressed",
  ].filter(Boolean);
  return `${kind}${where ? ` → ${where}` : ""}${flags.length ? ` (${flags.join(", ")})` : ""}`;
}

// ---- Searches ----

export interface SearchStats {
  scheduled: Entity[];
  correlation: Entity[];
  runs: number;
  skipped: number;
  failed: number;
  /** Scheduled or correlation searches with a finding, or that the scheduler skipped or failed. */
  problems: Entity[];
  /** The same, by why: skipped, failed, or each finding's check (its id). */
  attention: { reason: string; searches: Entity[] }[];
  /** The ones the scheduler spent the most time on (runs × average run time), top 5 of
   * those over HEAVY_SECS: a few seconds is nobody's problem. */
  heaviest: { search: Entity; secs: number }[];
  window?: string;
}

/** Scheduler time (seconds in the window) below which a search is not called heavy. */
export const HEAVY_SECS = 5;

export function searchStats(catalog: Catalog, row: ServerRow): SearchStats {
  // The same searches the Scheduler page counts: enabled scheduled searches and scheduled
  // views (a scheduled dashboard export runs, and can fail, like a search).
  const scheduled = [...ofBuilt(catalog, row, "savedSearch"), ...ofBuilt(catalog, row, "scheduledView")].filter(isScheduledSearch);
  const correlation = ofBuilt(catalog, row, "correlationSearch");
  let runs = 0, skipped = 0, failed = 0;
  let window: string | undefined;
  const problems: Entity[] = [];
  const heavy: { search: Entity; secs: number }[] = [];
  const why = new Map<string, Entity[]>();
  const add = (reason: string, e: Entity) => why.set(reason, [...(why.get(reason) ?? []), e]);
  for (const e of [...scheduled, ...correlation]) {
    const s = (usage(e).scheduler ?? {}) as Record<string, unknown>;
    const n = num(s.total) ?? 0, sk = num(s.skipped) ?? 0, f = num(s.failed) ?? 0;
    runs += n; skipped += sk; failed += f;
    window ??= str(s.window);
    if (sk || f || (e.health && e.health.status !== "ok")) problems.push(e);
    if (sk) add("skipped", e);
    if (f) add("failed", e);
    for (const c of e.health?.checks ?? []) if (c.status !== "ok") add(c.check, e);
    const avg = num(s.avgRuntimeSecs);
    if (n && avg && n * avg >= HEAVY_SECS) heavy.push({ search: e, secs: n * avg });
  }
  heavy.sort((a, b) => b.secs - a.secs);
  const attention = [...why.entries()].map(([reason, searches]) => ({ reason, searches: [...new Set(searches)] }))
    .sort((a, b) => b.searches.length - a.searches.length || a.reason.localeCompare(b.reason));
  return { scheduled, correlation, runs, skipped, failed, problems, attention, heaviest: heavy.slice(0, 5), window };
}

// ---- Apps ----

export interface AppStats {
  all: Entity[]; disabled: Entity[]; updates: Entity[]; incompatible: Entity[];
  /** Apps Splunk Enterprise ships disabled (left out of ``disabled``). */
  builtInDisabled: Entity[];
}

/** Apps every Splunk Enterprise install has, disabled. */
const BUILT_IN_DISABLED = new Set(["SplunkForwarder", "SplunkLightForwarder", "legacy", "sample_app", "splunk_archiver"]);

export function appStats(catalog: Catalog, row: ServerRow): AppStats {
  const all = ofBuilt(catalog, row, "app");
  const sb = (e: Entity) => (props(e).splunkbase ?? {}) as Record<string, unknown>;
  return {
    all,
    disabled: all.filter((e) => e.disabled && !BUILT_IN_DISABLED.has(e.name)),
    builtInDisabled: all.filter((e) => e.disabled && BUILT_IN_DISABLED.has(e.name)),
    updates: all.filter((e) => sb(e).updateAvailable === true),
    incompatible: all.filter((e) => sb(e).compatible === false),
  };
}

export const appUpdateText = (e: Entity) => {
  const p = props(e), sb = (p.splunkbase ?? {}) as Record<string, unknown>;
  return `${str(p.version) ?? "?"} → ${str(sb.latestVersion) ?? "?"}`;
};

// ---- Data models and summaries ----

export function summaries(catalog: Catalog, row: ServerRow): { models: Entity[]; accelerated: Entity[]; summaries: Entity[]; sizeMB: number; leftBehind: Set<string> } {
  const models = ofBuilt(catalog, row, "dataModel");
  const sums = ofBuilt(catalog, row, "accelerationSummary").sort((a, b) => (num(props(b).sizeMB) ?? 0) - (num(props(a).sizeMB) ?? 0));
  return {
    models,
    accelerated: models.filter((e) => props(e).accelerated === true),
    summaries: sums,
    sizeMB: sums.reduce((n, e) => n + (num(props(e).sizeMB) ?? 0), 0),
    // Data model summaries whose model is no longer accelerated.
    leftBehind: new Set(sums.filter((e) => {
      const p = props(e), m = models.find((d) => d.name === str(p.dataModel));
      return p.kind === "dataModel" && m !== undefined && props(m).accelerated === false;
    }).map((e) => e.id)),
  };
}

// ---- Access ----

export interface AccessStats {
  method?: string;
  /** SAML or other providers of the method in use. */
  providers: string[];
  /** LDAP strategies set up (in use only when the method is LDAP). */
  ldap: string[];
  users: Entity[];
  roles: Entity[];
  tokens: Entity[];
  /** Tokens that expire within 30 days of the build. */
  expiring: Entity[];
  /** Tokens past their expiry at the build. */
  expired: Entity[];
  neverExpire: Entity[];
}

const DAY = 86_400_000;

export function accessStats(catalog: Catalog, row: ServerRow, builtAt?: string): AccessStats {
  const inst = row.built.find((i) => (i.properties as Record<string, unknown> | undefined)?.authentication);
  const auth = ((inst?.properties as Record<string, unknown> | undefined)?.authentication ?? {}) as Record<string, unknown>;
  const ldap = Array.isArray(auth.ldapStrategies) ? (auth.ldapStrategies as { name?: string }[]).map((s) => s.name).filter((n): n is string => !!n) : [];
  const providers = Array.isArray(auth.providers) ? (auth.providers as string[]) : [];
  const tokens = ofBuilt(catalog, row, "authToken");
  const ref = builtAt ? Date.parse(builtAt) : Date.now();
  return {
    method: str(auth.type),
    providers,
    ldap,
    users: ofBuilt(catalog, row, "user"),
    roles: ofBuilt(catalog, row, "role"),
    tokens,
    expiring: tokens.filter((t) => { const x = str(props(t).expiresAt); const d = x === undefined ? NaN : Date.parse(x) - ref; return !t.disabled && d >= 0 && d < 30 * DAY; }),
    expired: tokens.filter((t) => { const x = str(props(t).expiresAt); return !t.disabled && x !== undefined && Date.parse(x) < ref; }),
    neverExpire: tokens.filter((t) => props(t).neverExpires === true),
  };
}

// ---- Exposure ----

export function exposure(catalog: Catalog, row: ServerRow): { restDefinitions: Entity[]; webRules: Entity[]; endpoints: Entity[] } {
  return {
    restDefinitions: ofBuilt(catalog, row, "restDefinition"),
    webRules: ofBuilt(catalog, row, "webExposeRule"),
    endpoints: ofBuilt(catalog, row, "restEndpoint"),
  };
}

// ---- Deployment server side ----

export interface DeploymentServing { clients: Entity[]; serverClasses: Entity[]; apps: { app: Entity; clients: number }[] }

/** What a deployment server built on this machine hands out: its clients, server classes and apps. */
export function deploymentServing(catalog: Catalog, row: ServerRow): DeploymentServing | undefined {
  const here = new Set(row.built.map((i) => i.id));
  const mine = (type: string) => catalog.ofType(type as Entity["type"]).filter((e) => e.instance !== undefined && here.has(e.instance));
  const clients = mine("deploymentClient");
  const serverClasses = mine("serverClass");
  const apps = mine("deploymentApp").map((app) => ({ app, clients: num(props(app).clientCount) ?? 0 })).sort((a, b) => b.clients - a.clients || a.app.name.localeCompare(b.app.name));
  if (!clients.length && !serverClasses.length && !apps.length) return undefined;
  return { clients, serverClasses, apps };
}

// ---- Changes ----

export interface ServerChanges { since: string; added: string[]; modified: string[]; removed: { id: string; name: string; type: string }[] }

/** What changed in the stacks built here since the build before, from the catalog's change summary. */
export function serverChanges(changes: ChangeSummary | undefined, row: ServerRow): ServerChanges | undefined {
  if (!changes) return undefined;
  const here = row.built.map((i) => `${i.id}:`);
  if (!here.length) return undefined;
  const mine = (id: string) => here.some((p) => id.startsWith(p));
  return {
    since: changes.previousGeneratedAt,
    added: changes.added.filter(mine),
    modified: changes.modified.filter(mine),
    removed: changes.removed.filter((r) => mine(r.id)).map((r) => ({ id: r.id, name: r.name, type: r.type })),
  };
}

/** The license used a day on a server a stack was built on (MB), when the build read it. */
export function licenceDaily(row: ServerRow): DailySeries | undefined {
  for (const i of row.built) {
    const d = (i.properties as Record<string, unknown> | undefined)?.licenseDaily as DailySeries | undefined;
    if (d && Array.isArray(d.counts) && d.counts.length) return d;
  }
  return undefined;
}

// ---- Where a forwarder sends ----

export interface Receiver { row: ServerRow; kbReceived24h?: number }

/** The servers a forwarder's data reaches: the stacks that saw it send, by the server each
 * is built on, with what each received from it in 24 hours. */
export function receiversOf(row: ServerRow, all: ServerRow[]): Receiver[] {
  const out = new Map<string, Receiver>();
  for (const e of row.objects) {
    if ((e.type !== "forwarder" && e.type !== "streamForwarder") || !e.instance) continue;
    const to = all.find((r) => r.key !== row.key && r.built.some((i) => i.id === e.instance));
    if (!to) continue;
    const kb = num(observed(e).kbReceived24h);
    const prev = out.get(to.key);
    out.set(to.key, { row: to, kbReceived24h: kb !== undefined ? Math.max(prev?.kbReceived24h ?? 0, kb) : prev?.kbReceived24h });
  }
  return [...out.values()];
}

/** Output groups that deployment apps send to this server (a deployment client). */
export function deployedOutputs(catalog: Catalog, row: ServerRow): Entity[] {
  const managers = new Set(row.managedBy), apps = new Set(row.apps);
  return catalog.ofType("outputGroup").filter((e) => e.instance !== undefined && managers.has(e.instance) && apps.has(str(props(e).deploymentApp) ?? ""));
}

// ---- Indexer cluster ----

export interface ClusterInfo {
  label: string;
  /** This server as a peer: status, searchable, buckets, from the manager's reading. */
  peer?: { status?: string; searchable?: boolean; buckets?: number };
  /** The cluster as its manager (a stack built here) sees it. */
  manager?: { replicationFactor?: number; searchFactor?: number; replicationFactorMet?: boolean; searchFactorMet?: boolean; maintenanceMode?: boolean; indexingReady?: boolean };
  /** The cluster's state as its manager reads it, on any member (a down peer: are the copies
   * still there?), and the manager's row when that is another server. */
  state?: ClusterInfo["manager"];
  managerRow?: ServerRow;
  /** The cluster's other servers in the catalog. */
  members: ServerRow[];
  /** The newest Splunk version in the cluster, when this server runs an older one. */
  newerVersion?: string;
}

const versionParts = (v: string) => v.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
export function compareVersions(a: string, b: string): number {
  const x = versionParts(a), y = versionParts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

export function clusterInfo(row: ServerRow, all: ServerRow[]): ClusterInfo | undefined {
  const managed = row.built.map((i) => (i.properties as Record<string, unknown> | undefined)?.indexerCluster as ClusterInfo["manager"] & { label?: string } | undefined).find(Boolean);
  const label = row.clusterLabel ?? managed?.label;
  if (!label) return undefined;
  let peer: ClusterInfo["peer"];
  for (const e of row.objects) {
    if (e.type !== "splunkServer") continue;
    const o = observed(e);
    if (o.clusterPeerStatus !== undefined || o.buckets !== undefined) {
      peer = { status: str(o.clusterPeerStatus), searchable: typeof o.searchable === "boolean" ? o.searchable : undefined, buckets: num(o.buckets) };
    }
  }
  // Its peers, and its manager (a stack built on it read the cluster).
  const managerOf = (r: ServerRow) => r.built.some((i) => ((i.properties as Record<string, unknown> | undefined)?.indexerCluster as { label?: string } | undefined)?.label === label);
  const members = all.filter((r) => r.key !== row.key && (r.clusterLabel === label || managerOf(r)));
  const managerRow = managed ? undefined : members.find(managerOf);
  const state = managed ?? managerRow?.built.map((i) => (i.properties as Record<string, unknown> | undefined)?.indexerCluster as ClusterInfo["manager"] & { label?: string } | undefined).find((x) => x?.label === label);
  const versions = [row, ...members].map((r) => r.version).filter((v): v is string => !!v).sort(compareVersions);
  const newest = versions[versions.length - 1];
  return {
    label, peer, manager: managed, state, managerRow, members,
    newerVersion: row.version && newest && compareVersions(row.version, newest) < 0 ? newest : undefined,
  };
}

// ---- Search limits ----

export interface SearchLimits { total: number; scheduler: number; summaries: number; cores: number; defaults: boolean }

/** How many searches may run at once on a server a stack was built on: limits.conf's
 * base_max_searches + max_searches_per_cpu × cores, the scheduler's share of that
 * (max_searches_perc) and the summaries' share of the scheduler's (auto_summary_perc).
 * Splunk's defaults where the build did not read limits.conf. */
export function searchLimits(row: ServerRow): SearchLimits | undefined {
  if (!row.built.length || !row.cpuCores) return undefined;
  const l = row.built.map((i) => (i.properties as Record<string, unknown> | undefined)?.searchLimits as Record<string, number> | undefined).find(Boolean);
  const base = num(l?.baseMaxSearches) ?? 6, perCpu = num(l?.maxSearchesPerCpu) ?? 1;
  const perc = num(l?.maxSearchesPerc) ?? 50, auto = num(l?.autoSummaryPerc) ?? 50;
  const total = Math.floor(base + perCpu * row.cpuCores);
  const scheduler = Math.floor((total * perc) / 100);
  return { total, scheduler, summaries: Math.floor((scheduler * auto) / 100), cores: row.cpuCores, defaults: !l };
}
