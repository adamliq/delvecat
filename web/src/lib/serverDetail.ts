/**
 * What the catalog says about one server beyond its own objects: the indexes, searches, apps,
 * summaries, users and tokens of the stacks built on it, what sends data to it and where it
 * sends, what its deployment server hands out, and what changed since the build before.
 * Everything here is read from objects the catalog already holds; nothing is fetched.
 */
import type { Catalog } from "./catalog";
import type { ChangeSummary, Entity } from "../generated/catalog";
import type { DailySeries } from "./health";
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
  /** Nothing arrived in the days the build counted (all zero), or it holds no events. */
  empty: boolean;
}

export function indexStats(catalog: Catalog, row: ServerRow): IndexStat[] {
  return ofBuilt(catalog, row, "index").map((e) => {
    const p = props(e), o = observed(e);
    const daily = o.dailyEvents as DailySeries | undefined;
    const events = num(o.totalEventCount);
    const empty = events === 0 || (events === undefined && daily !== undefined && daily.counts.every((c) => !c));
    return {
      index: e, sizeMB: num(o.currentDBSizeMB), events, retentionDays: num(p.retentionDays),
      maxSizeMB: num(p.maxTotalDataSizeMB), licenceMBPerDay: num(o.licenseMBPerDay), empty,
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
  const scheduled = ofBuilt(catalog, row, "savedSearch").filter((e) => props(e).isScheduled === true);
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

export interface AppStats { all: Entity[]; disabled: Entity[]; updates: Entity[]; incompatible: Entity[] }

export function appStats(catalog: Catalog, row: ServerRow): AppStats {
  const all = ofBuilt(catalog, row, "app");
  const sb = (e: Entity) => (props(e).splunkbase ?? {}) as Record<string, unknown>;
  return {
    all,
    disabled: all.filter((e) => e.disabled),
    updates: all.filter((e) => sb(e).updateAvailable === true),
    incompatible: all.filter((e) => sb(e).compatible === false),
  };
}

export const appUpdateText = (e: Entity) => {
  const p = props(e), sb = (p.splunkbase ?? {}) as Record<string, unknown>;
  return `${str(p.version) ?? "?"} → ${str(sb.latestVersion) ?? "?"}`;
};

// ---- Data models and summaries ----

export function summaries(catalog: Catalog, row: ServerRow): { models: Entity[]; accelerated: Entity[]; summaries: Entity[]; sizeMB: number } {
  const models = ofBuilt(catalog, row, "dataModel");
  const sums = ofBuilt(catalog, row, "accelerationSummary").sort((a, b) => (num(props(b).sizeMB) ?? 0) - (num(props(a).sizeMB) ?? 0));
  return {
    models,
    accelerated: models.filter((e) => props(e).accelerated === true),
    summaries: sums,
    sizeMB: sums.reduce((n, e) => n + (num(props(e).sizeMB) ?? 0), 0),
  };
}

// ---- Access ----

export interface AccessStats {
  method?: string;
  providers: string[];
  users: Entity[];
  roles: Entity[];
  tokens: Entity[];
  /** Tokens that expire within 30 days of the build (or have expired). */
  expiring: Entity[];
  neverExpire: Entity[];
}

const DAY = 86_400_000;

export function accessStats(catalog: Catalog, row: ServerRow, builtAt?: string): AccessStats {
  const inst = row.built.find((i) => (i.properties as Record<string, unknown> | undefined)?.authentication);
  const auth = ((inst?.properties as Record<string, unknown> | undefined)?.authentication ?? {}) as Record<string, unknown>;
  const ldap = Array.isArray(auth.ldapStrategies) ? (auth.ldapStrategies as { name?: string }[]).map((s) => s.name).filter((n): n is string => !!n) : [];
  const providers = [...(Array.isArray(auth.providers) ? (auth.providers as string[]) : []), ...ldap.map((n) => `${n} (LDAP)`)];
  const tokens = ofBuilt(catalog, row, "authToken");
  const ref = builtAt ? Date.parse(builtAt) : Date.now();
  return {
    method: str(auth.type),
    providers,
    users: ofBuilt(catalog, row, "user"),
    roles: ofBuilt(catalog, row, "role"),
    tokens,
    expiring: tokens.filter((t) => { const x = str(props(t).expiresAt); return !t.disabled && x !== undefined && Date.parse(x) - ref < 30 * DAY; }),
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

/** The licence used a day on a server a stack was built on (MB), when the build read it. */
export function licenceDaily(row: ServerRow): DailySeries | undefined {
  for (const i of row.built) {
    const d = (i.properties as Record<string, unknown> | undefined)?.licenseDaily as DailySeries | undefined;
    if (d && Array.isArray(d.counts) && d.counts.length) return d;
  }
  return undefined;
}
