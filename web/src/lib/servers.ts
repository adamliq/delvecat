/**
 * Every Splunk server the catalog knows of, one row per machine: the stacks built (their
 * server roles from server/info), the servers they reach (search peers, cluster and
 * license peers: the Servers part), forwarders seen sending, deployment clients, Stream
 * forwarders, hosts that are one of these machines, Edge Processors and Splunk Cloud
 * stacks. The roles of one machine are joined by the build's sameMachine links (by name)
 * and by splunkServerOf (a host or forwarder that is a stack's own server).
 */
import type { Catalog } from "./catalog";
import type { Entity, Instance } from "../generated/catalog";

export type Health = "critical" | "warning" | "ok";

export interface ServerCheck {
  check: string;
  status: string;
  message: string;
  /** The object the check is on. */
  on: Entity;
}

/** outputs.conf, as a sentence: whether it indexes what it forwards, and which setting says so. */
export function indexAndForwardOf(p: Record<string, unknown>): string | undefined {
  const local = p.indexesLocally;
  if (typeof local !== "boolean") return undefined;
  const groups = Array.isArray(p.tcpoutDefaultGroups) ? (p.tcpoutDefaultGroups as string[]) : [];
  // Nothing forwarded: whether it indexes "what it forwards" says nothing.
  if (!groups.length) return undefined;
  const how = typeof p.localIndexing === "boolean"
    ? `[indexAndForward] index = ${p.localIndexing}`
    : `indexAndForward = ${p.indexAndForward}`;
  const selective = p.selectiveIndexing === true ? ", only events routed to local" : "";
  const to = groups.length ? `; forwards to ${groups.join(", ")}` : "";
  return `${local ? "Yes" : "No"} (${how}${selective})${to}`;
}

export interface ServerRow {
  key: string;
  name: string;
  /** Roles, in a fixed order (ROLE_ORDER). */
  roles: string[];
  version?: string;
  /** Versions reported by different roles of the machine, when they disagree. */
  otherVersions: string[];
  os?: string;
  ip?: string;
  /** The stacks built on this server (one machine can hold several). */
  built: Instance[];
  /** The stacks that know of this machine (instance ids). */
  stacks: string[];
  lastSeen?: string;
  cpuCores?: number;
  memoryMB?: number;
  cpuUsedPct?: number;
  memUsedPct?: number;
  clusterLabel?: string;
  site?: string;
  startedAt?: string;
  /** splunkd's health report (green, yellow, red). */
  splunkdHealth?: string;
  /** outputs.conf: whether it indexes what it forwards, and how it is set. */
  indexAndForward?: string;
  /** How the stacks that reach it see it: "search peer: Up", "SHC captain"... */
  states: string[];
  /** KB received from it in the last 24 hours, the most any one stack received. */
  kbReceived24h?: number;
  /** Stream sourcetypes a Stream forwarder sent (stream:dns...), and how many events, in its window. */
  streams: string[];
  streamEvents?: number;
  indexes: string[];
  sourcetypeCount?: number;
  serverClasses: string[];
  apps: string[];
  /** Deployment servers that manage it (instance ids). */
  managedBy: string[];
  health?: Health;
  checks: ServerCheck[];
  /** Its objects in the catalog: forwarder, deployment client, host, platform object... */
  objects: Entity[];
  /** Inputs on it (HEC tokens apart), and its HEC tokens, where the catalog knows them. */
  inputCount?: number;
  hecTokenCount?: number;
  /** Stacks that saw this machine use Splunk's default certificate (instance ids). */
  defaultCertSeenBy?: string[];
}

/** Splunk's server_roles, as the page names them (kv_store and the like are left out). */
const SPLUNK_ROLES: Record<string, string> = {
  search_head: "Search head",
  cluster_search_head: "Search head",
  shc_member: "SHC member",
  shc_captain: "SHC captain",
  shc_deployer: "SHC deployer",
  indexer: "Indexer",
  cluster_slave: "Cluster peer",
  cluster_peer: "Cluster peer",
  cluster_master: "Cluster manager",
  cluster_manager: "Cluster manager",
  deployment_server: "Deployment server",
  license_master: "License manager",
  license_manager: "License manager",
  management_console: "Monitoring console",
  heavyweight_forwarder: "Heavy forwarder",
  lightweight_forwarder: "Light forwarder",
  universal_forwarder: "Universal forwarder",
  search_peer: "Indexer",
};

const FORWARDER_KINDS: Record<string, string> = { uf: "Universal forwarder", full: "Heavy forwarder", lwf: "Light forwarder" };

export const ROLE_ORDER = [
  "Splunk Cloud",
  "Search head",
  "SHC captain",
  "SHC member",
  "SHC deployer",
  "Indexer",
  "Cluster manager",
  "Cluster peer",
  "License manager",
  "Monitoring console",
  "Deployment server",
  "Stream app",
  "Receives HEC",
  "Syslog server",
  "Heavy forwarder",
  "Light forwarder",
  "Universal forwarder",
  "Deployment client",
  "Stream forwarder",
  "Edge Processor",
  "SOAR",
  "UBA",
  "Splunk server",
  "Sends data",
];

const MACHINE_TYPES = new Set(["splunkServer", "host", "forwarder", "deploymentClient", "streamForwarder"]);

export const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v : undefined);
export const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
export const props = (e: Entity): Record<string, unknown> => (e.properties ?? {}) as Record<string, unknown>;
export const observed = (e: Entity): Record<string, unknown> => (props(e).observed ?? {}) as Record<string, unknown>;

function later(a: string | undefined, b: string | undefined): string | undefined {
  if (!a) return b;
  if (!b) return a;
  return Date.parse(b) > Date.parse(a) ? b : a;
}

const RANK: Record<string, number> = { critical: 2, warning: 1, ok: 0 };

/** Roles of a stack built here, from its server roles and kind. */
export function stackRoles(inst: Instance): string[] {
  if (inst.kind === "soar") return ["SOAR"];
  if (inst.kind === "uba") return ["UBA"];
  if (inst.kind === "deploymentServer") return ["Deployment server"];
  const roles = new Set<string>();
  if (inst.kind === "splunkCloud") roles.add("Splunk Cloud");
  for (const r of (inst as { roles?: string[] }).roles ?? []) {
    const label = SPLUNK_ROLES[r];
    if (label) roles.add(label);
  }
  return [...roles];
}

function sortRoles(roles: Iterable<string>): string[] {
  return [...new Set(roles)].sort((a, b) => ROLE_ORDER.indexOf(a) - ROLE_ORDER.indexOf(b));
}

const serverName = (inst: Instance | undefined): string | undefined =>
  str((inst?.properties as Record<string, unknown> | undefined)?.serverName);

/** The machine name an object stands for. */
function nameOf(e: Entity): string {
  return str(props(e).hostname) ?? str(e.displayName) ?? e.name;
}

const SERVERS = new WeakMap<Catalog, ServerRow[]>();
/** Every server, one row per machine; most roles and worst health first is left to the page.
 * Worked out once per catalog (the Servers page and every object page use it): read-only. */
export function servers(catalog: Catalog): ServerRow[] {
  let rows = SERVERS.get(catalog);
  if (!rows) SERVERS.set(catalog, (rows = buildServers(catalog)));
  return rows;
}

function buildServers(catalog: Catalog): ServerRow[] {
  const instances = catalog.bundle.instances ?? [];
  const byInstance = new Map(instances.map((i) => [i.id, i]));
  // Union-find over the machine objects, joined by sameMachine links.
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    let y = x;
    while (parent.get(y) !== r) { const next = parent.get(y)!; parent.set(y, r); y = next; }
    return r;
  };
  const join = (a: string, b: string) => { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(rb, ra); };
  const machines: Entity[] = [];
  for (const t of MACHINE_TYPES) for (const e of catalog.ofType(t)) { machines.push(e); parent.set(e.id, e.id); }
  for (const e of machines) {
    catalog.eachEdgeOfType(e.id, true, "sameMachine", (_x, other) => { if (other && parent.has(other.id)) join(e.id, other.id); });
  }
  // A stack built on a machine: the hosts and forwarders that are its own server.
  const builtOn = new Map<string, string>(); // instance id -> group root
  for (const e of machines) {
    const of = props(e).splunkServerOf;
    if (Array.isArray(of)) for (const id of of) if (typeof id === "string" && !builtOn.has(id)) builtOn.set(id, e.id);
  }
  const groups = new Map<string, Entity[]>();
  for (const e of machines) {
    const root = find(e.id);
    // A host alone is a data source, not a Splunk server: kept only with another role, or
    // as a stack's own server.
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root)!.push(e);
  }
  const stackOf = new Map<string, Instance[]>();
  for (const [inst, member] of builtOn) {
    const i = byInstance.get(inst);
    if (!i) continue;
    const root = find(member);
    if (!stackOf.has(root)) stackOf.set(root, []);
    stackOf.get(root)!.push(i);
  }
  // Stacks with the Stream app: its streams and forwarder groups are configured there.
  const streamApp = new Set<string>();
  for (const t of ["streamDefinition", "streamGroup"]) for (const e of catalog.ofType(t)) if (e.instance) streamApp.add(e.instance);
  // A stack whose build read an rsyslog configuration runs on the syslog server.
  const syslogServer = new Set<string>();
  for (const e of catalog.ofType("rsyslogConfig")) if (e.instance) syslogServer.add(e.instance);
  const platform = new Map<string, Entity>();
  for (const e of catalog.ofType("instance")) if (e.instance) platform.set(e.instance, e);

  const rows: ServerRow[] = [];
  const builtRows = new Set<string>();
  const row = (key: string, name: string): ServerRow => ({
    key, name, roles: [], otherVersions: [], built: [], states: [], streams: [], stacks: [], indexes: [], serverClasses: [], apps: [], managedBy: [], checks: [], objects: [],
  });
  const addHealth = (r: ServerRow, e: Entity) => {
    const h = (e as { health?: { status?: string; checks?: { check: string; status: string; message: string }[] } }).health;
    // Copies of one object in several stacks report the same finding: listed once.
    for (const c of h?.checks ?? []) {
      if (c.status !== "ok" && !r.checks.some((x) => x.check === c.check && x.message === c.message)) {
        r.checks.push({ check: c.check, status: c.status, message: c.message, on: e });
      }
    }
    const s = h?.status as Health | undefined;
    if (s && (r.health === undefined || RANK[s] > RANK[r.health])) r.health = s;
  };
  const addVersion = (r: ServerRow, v: string | undefined) => {
    if (!v) return;
    if (!r.version) r.version = v;
    else if (v !== r.version && !r.otherVersions.includes(v)) r.otherVersions.push(v);
  };
  const addBuilt = (r: ServerRow, inst: Instance) => {
    r.built.push(inst);
    builtRows.add(inst.id);
    const p = (inst.properties ?? {}) as Record<string, unknown>;
    r.roles.push(...stackRoles(inst));
    if (streamApp.has(inst.id)) r.roles.push("Stream app");
    if (syslogServer.has(inst.id)) r.roles.push("Syslog server");
    addVersion(r, inst.version);
    r.os = r.os ?? str(p.os);
    const pe = platform.get(inst.id);
    if (pe) { r.objects.push(pe); addHealth(r, pe); }
    if (!r.stacks.includes(inst.id)) r.stacks.push(inst.id);
  };

  for (const [root, members] of groups) {
    const built = stackOf.get(root) ?? [];
    const roleful = members.some((e) => e.type !== "host");
    if (!roleful && !built.length) continue;
    const pick = members.find((e) => e.type === "splunkServer") ?? members.find((e) => e.type === "deploymentClient") ?? members.find((e) => e.type === "forwarder") ?? members[0];
    const r = row(root, serverName(built[0]) ?? nameOf(pick));
    for (const i of built) addBuilt(r, i);
    for (const e of members) {
      r.objects.push(e);
      addHealth(r, e);
      if (e.instance && !r.stacks.includes(e.instance)) r.stacks.push(e.instance);
      const p = props(e), o = observed(e);
      if (e.type === "splunkServer") {
        for (const role of (p.roles as string[] | undefined) ?? []) {
          const label = SPLUNK_ROLES[role];
          if (label) r.roles.push(label);
        }
        if (!r.roles.length) r.roles.push("Splunk server");
        addVersion(r, str(p.version));
        r.os = r.os ?? ([str(p.os), str(p.arch)].filter(Boolean).join(" ") || undefined);
        r.cpuCores = r.cpuCores ?? num(p.cpuCores);
        r.memoryMB = r.memoryMB ?? num(p.memoryMB);
        r.clusterLabel = r.clusterLabel ?? str(p.clusterLabel);
        r.site = r.site ?? str(p.site);
        r.cpuUsedPct = r.cpuUsedPct ?? num(o.cpuUsedPct);
        r.memUsedPct = r.memUsedPct ?? num(o.memUsedPct);
        r.startedAt = later(r.startedAt, str(o.startedAt));
        r.splunkdHealth = r.splunkdHealth ?? str(o.health);
        r.indexAndForward = r.indexAndForward ?? indexAndForwardOf(p);
        const state = (what: string, v: unknown) => {
          const s = str(v);
          if (s && !r.states.includes(`${what}: ${s}`)) r.states.push(`${what}: ${s}`);
        };
        state("search peer", o.searchPeerStatus);
        state("indexer cluster peer", o.clusterPeerStatus);
        state("SHC member", o.shcStatus);
        if (o.shcCaptain === true && !r.states.includes("SHC captain")) r.states.push("SHC captain");
        if (o.searchable === false) state("indexer cluster", "not searchable");
        if (typeof o.licenseWarnings === "number" && o.licenseWarnings > 0) state("license warnings", String(o.licenseWarnings));
      } else if (e.type === "forwarder") {
        r.roles.push(FORWARDER_KINDS[str(p.fwdType) ?? ""] ?? "Universal forwarder");
        addVersion(r, str(p.version));
        r.os = r.os ?? ([str(p.os), str(p.arch)].filter(Boolean).join(" ") || undefined);
        r.lastSeen = later(r.lastSeen, str(o.lastSeen));
        const kb = num(o.kbReceived24h);
        // The most any one stack received: stacks merged into one catalog can each hold a
        // copy of the same forwarder and its traffic.
        if (kb !== undefined) r.kbReceived24h = Math.max(r.kbReceived24h ?? 0, kb);
      } else if (e.type === "deploymentClient") {
        r.roles.push("Deployment client");
        if (str(p.package) === "universal_forwarder") r.roles.push("Universal forwarder");
        addVersion(r, str(p.splunkVersion));
        r.os = r.os ?? str(p.machineType);
        r.ip = r.ip ?? str(p.ip);
        r.lastSeen = later(r.lastSeen, str(o.lastPhoneHome));
        for (const c of (p.serverClasses as string[] | undefined) ?? []) if (!r.serverClasses.includes(c)) r.serverClasses.push(c);
        for (const a of Object.keys((o.apps as Record<string, unknown> | undefined) ?? {})) if (!r.apps.includes(a)) r.apps.push(a);
        if (e.instance && !r.managedBy.includes(e.instance)) r.managedBy.push(e.instance);
      } else if (e.type === "streamForwarder") {
        r.roles.push("Stream forwarder");
        r.lastSeen = later(r.lastSeen, str(o.lastSeen));
        for (const st of (o.sourcetypes as string[] | undefined) ?? []) if (!r.streams.includes(st)) r.streams.push(st);
        const n = num(o.eventCount);
        if (n !== undefined) r.streamEvents = Math.max(r.streamEvents ?? 0, n);
        for (const i of (o.indexes as string[] | undefined) ?? []) if (!r.indexes.includes(i)) r.indexes.push(i);
      } else if (e.type === "host") {
        r.roles.push("Sends data");
        r.lastSeen = later(r.lastSeen, str(o.lastSeen));
        for (const i of (o.indexes as string[] | undefined) ?? []) if (!r.indexes.includes(i)) r.indexes.push(i);
        const st = num(o.sourcetypeCount);
        if (st !== undefined) r.sourcetypeCount = Math.max(r.sourcetypeCount ?? 0, st);
      }
    }
    r.roles = sortRoles(r.roles);
    rows.push(r);
  }
  // Stacks built on a machine no other object names: with a row of the same server name
  // (another stack built on that machine), else a row of their own.
  const byName = new Map(rows.map((r) => [r.name.toLowerCase(), r]));
  for (const inst of instances) {
    if (builtRows.has(inst.id)) continue;
    const name = serverName(inst) ?? inst.name ?? inst.id;
    let r = byName.get(name.toLowerCase());
    if (!r) {
      r = row(`instance:${inst.id}`, name);
      rows.push(r);
      byName.set(name.toLowerCase(), r);
    }
    addBuilt(r, inst);
    r.roles = sortRoles(r.roles);
  }
  // Edge Processors and Splunk Cloud stacks: one row each however many stacks list them.
  const shared = new Map<string, ServerRow>();
  const sharedRow = (key: string, name: string, role: string, e: Entity, version?: string) => {
    let r = shared.get(key);
    if (!r) {
      r = row(key, name);
      r.roles = [role];
      shared.set(key, r);
      rows.push(r);
    }
    addVersion(r, version);
    r.objects.push(e);
    addHealth(r, e);
    if (e.instance && !r.stacks.includes(e.instance)) r.stacks.push(e.instance);
  };
  for (const e of catalog.ofType("dmEdgeProcessor")) {
    const id = str(props(e).processorId) ?? e.name;
    sharedRow(`edge:${id}`, e.displayName ?? e.name, "Edge Processor", e);
  }
  for (const e of catalog.ofType("splunkCloudTenant")) {
    const p = props(e);
    const host = str(p.tenantHostname) ?? e.name;
    sharedRow(`cloud:${host.toLowerCase()}`, host, "Splunk Cloud", e, str(p.version));
  }
  // Stacks that search other servers (search peers) are search heads, whether or not
  // splunkd lists the role (a standalone server that adds peers does not).
  const searchesPeers = new Set(catalog.ofType("splunkServer")
    .filter((e) => e.instance && props(e).thisServer !== true && str(observed(e).searchPeerStatus))
    .map((e) => e.instance!));
  // The default certificate, by the host that uses it, from each stack's reading.
  const certHosts = new Map<string, string[]>();
  const certSeen = new Map<string, Entity>();
  for (const e of catalog.ofType("instance")) {
    const hosts = (e.usage as Record<string, unknown> | undefined)?.defaultCertHosts;
    if (!Array.isArray(hosts) || !e.instance) continue;
    certSeen.set(e.instance, e);
    for (const h of hosts) if (typeof h === "string") certHosts.set(shortHost(h), [...new Set([...(certHosts.get(shortHost(h)) ?? []), e.instance])]);
  }
  // Every name a server row goes by: a host the certificate is on but no row names stays on the stack's row.
  const rowNames = (r: ServerRow) => new Set([r.name, ...r.objects.filter((e) => e.type === "host" || e.type === "splunkServer").map((e) => e.name)].map(shortHost));
  const known = new Set(rows.flatMap((r) => [...rowNames(r)]));
  for (const r of rows) {
    r.indexes.sort();
    if (r.built.some((i) => searchesPeers.has(i.id)) && !r.roles.includes("Search head")) r.roles = sortRoles([...r.roles, "Search head"]);
    const names = rowNames(r);
    const seenBy = [...names].flatMap((n) => certHosts.get(n) ?? []);
    if (seenBy.length) r.defaultCertSeenBy = [...new Set(seenBy)];
    // The stack's finding names the servers that use the certificate: it belongs on those, not
    // on the server whose stack saw them.
    const certCheck = r.checks.find((c) => c.check === "defaultCertificate");
    if (seenBy.length && !certCheck) {
      r.checks.push({ check: "defaultCertificate", status: "warning", message: "This server uses a certificate from Splunk's default certificate authority: replace it with your own before 1 March 2027", on: certSeen.get(seenBy[0])! });
      if (r.health === undefined || RANK[r.health] < RANK.warning) r.health = "warning";
    } else if (!seenBy.length && certCheck) {
      const built = new Set(r.built.map((i) => i.id));
      const unmatched = [...certHosts].filter(([h, by]) => !known.has(h) && by.some((i) => built.has(i))).map(([h]) => h).sort();
      if (unmatched.length) {
        certCheck.message = `${unmatched.length === 1 ? "A Splunk instance" : `${unmatched.length} Splunk instances`} this stack saw, not matched to a server here (${unmatched.join(", ")}), ${unmatched.length === 1 ? "uses" : "use"} a certificate from Splunk's default certificate authority: replace it with your own before 1 March 2027`;
      } else {
        r.checks = r.checks.filter((c) => c !== certCheck);
        if (r.health) r.health = r.checks.reduce<Health>((h, c) => (RANK[c.status] > RANK[h] ? (c.status as Health) : h), "ok");
      }
    }
    const inputs = serverInputs(catalog, r).reduce((n, [, xs]) => n + xs.length, 0);
    if (inputs) r.inputCount = inputs;
    const tokens = hecTokens(catalog, r);
    if (tokens.length) r.hecTokenCount = tokens.length;
    // HEC on, with a token that takes data: it receives over HTTP.
    const hecOn = r.built.some((i) => ((i.properties as Record<string, unknown> | undefined)?.httpEventCollector as { enabled?: boolean } | undefined)?.enabled !== false
      && (i.properties as Record<string, unknown> | undefined)?.httpEventCollector !== undefined);
    if (hecOn && tokens.some((t) => !t.disabled)) r.roles = sortRoles([...r.roles, "Receives HEC"]);
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

/** How many servers have each role, in ROLE_ORDER. */
export function roleCounts(rows: ServerRow[]): [string, number][] {
  const n = new Map<string, number>();
  for (const r of rows) for (const role of r.roles) n.set(role, (n.get(role) ?? 0) + 1);
  return ROLE_ORDER.filter((r) => n.has(r)).map((r) => [r, n.get(r)!]);
}

/** Servers per Splunk version, newest first. */
export function versionCounts(rows: ServerRow[]): [string, number][] {
  const n = new Map<string, number>();
  for (const r of rows) if (r.version) n.set(r.version, (n.get(r.version) ?? 0) + 1);
  const parts = (v: string) => v.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  return [...n].sort(([a], [b]) => {
    const pa = parts(a), pb = parts(b);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pb[i] ?? 0) - (pa[i] ?? 0);
    return 0;
  });
}

const HEALTH_RANK: Record<string, number> = { critical: 0, warning: 1, ok: 2 };

/** Worst health first (critical, warning, OK, unknown), then by name. */
const nameOrder = new Intl.Collator(undefined).compare;
export function byHealth(rows: ServerRow[]): ServerRow[] {
  // A collator, not localeCompare: much quicker over tens of thousands of servers, same order.
  return [...rows].sort((a, b) => (HEALTH_RANK[a.health ?? ""] ?? 3) - (HEALTH_RANK[b.health ?? ""] ?? 3) || nameOrder(a.name, b.name));
}

const DAY_MS = 86_400_000;

/** Not seen in the 24 hours before ``ref`` (the catalog's build time): catalogs are built
 * daily, so a server last seen before that sent nothing in the last build's window. */
export function isStale(row: ServerRow, ref: string | undefined): boolean {
  const seen = row.lastSeen ? Date.parse(row.lastSeen) : NaN;
  const at = ref ? Date.parse(ref) : NaN;
  return Number.isFinite(seen) && Number.isFinite(at) && at - seen > DAY_MS;
}

/** "3 hours ago", "35 days ago" (before ``ref``, the build time, or now). */
export function ageText(iso: string | undefined, ref?: string): string {
  const t = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(t)) return "";
  const at = ref && Number.isFinite(Date.parse(ref)) ? Date.parse(ref) : Date.now();
  const min = Math.max(0, Math.round((at - t) / 60_000));
  const say = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"} ago`;
  if (min < 60) return min <= 1 ? "just now" : say(min, "minute");
  if (min < 48 * 60) return say(Math.round(min / 60), "hour");
  return say(Math.round(min / 1440), "day");
}

/** KB in the unit that reads best: "820 KB", "1.4 MB", "2.1 GB". */
export function kbText(kb: number | undefined): string {
  if (kb === undefined) return "";
  if (kb < 1024) return `${Math.round(kb).toLocaleString()} KB`;
  if (kb < 1024 ** 2) return `${(kb / 1024).toFixed(1)} MB`;
  return `${(kb / 1024 ** 2).toFixed(1)} GB`;
}

// Roles whose version is Splunk Enterprise's (or Cloud's): SOAR, UBA and Edge Processor
// have versions of their own.
const RECEIVERS = new Set(["Indexer", "Cluster peer", "Splunk Cloud"]);
const SENDERS = new Set(["Heavy forwarder", "Light forwarder", "Universal forwarder"]);
const OWN_VERSIONS = new Set(["SOAR", "UBA", "Edge Processor"]);

const versionParts = (v: string) => v.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
function newer(a: string, b: string): boolean {
  const pa = versionParts(a), pb = versionParts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0);
  return false;
}

export interface VersionMismatch { stack: string; message: string; servers: string[] }

/** Per stack: forwarders newer than every indexer they may send to (Splunk supports
 * forwarders up to the indexers' version), and more than one major version in use. */
export function versionMismatches(rows: ServerRow[]): VersionMismatch[] {
  const out: VersionMismatch[] = [];
  // Rows grouped by stack once: filtering every row per stack is slow with hundreds of stacks.
  const byStack = new Map<string, ServerRow[]>();
  for (const r of rows) {
    const versioned = !!r.version && !r.roles.some((x) => OWN_VERSIONS.has(x));
    for (const s of new Set(r.stacks)) {
      if (!byStack.has(s)) byStack.set(s, []);
      if (versioned) byStack.get(s)!.push(r);
    }
  }
  for (const s of [...byStack.keys()].sort()) {
    const inStack = byStack.get(s)!;
    const receivers = inStack.filter((r) => r.roles.some((x) => RECEIVERS.has(x)));
    const newest = receivers.reduce<string | undefined>((m, r) => (!m || newer(r.version!, m) ? r.version : m), undefined);
    if (newest) {
      const ahead = inStack.filter((r) => r.roles.some((x) => SENDERS.has(x)) && !r.roles.some((x) => RECEIVERS.has(x)) && newer(r.version!, newest));
      if (ahead.length) out.push({ stack: s, servers: ahead.map((r) => r.name), message: `forwarders newer than the indexers (${newest})` });
    }
    // Splunk Cloud is upgraded by Splunk, on its own schedule: not counted here.
    const majors = [...new Set(inStack.filter((r) => !r.roles.includes("Splunk Cloud")).map((r) => versionParts(r.version!)[0]))].sort((a, b) => a - b);
    if (majors.length > 1) {
      out.push({ stack: s, servers: inStack.filter((r) => !r.roles.includes("Splunk Cloud")).map((r) => r.name), message: `${majors.length} major versions in use (${majors.map((m) => `${m}.x`).join(", ")})` });
    }
  }
  return out;
}

/** A server's catalog objects by type, each with the stacks it is in: "Host · 2 stacks". */
export function objectsByType(objects: Entity[]): { type: Entity["type"]; first: Entity; instances: string[] }[] {
  const by = new Map<string, { type: Entity["type"]; first: Entity; instances: string[] }>();
  for (const e of objects) {
    const g = by.get(e.type) ?? { type: e.type, first: e, instances: [] };
    if (e.instance && !g.instances.includes(e.instance)) g.instances.push(e.instance);
    by.set(e.type, g);
  }
  return [...by.values()];
}

const PRODUCT_TYPES: Record<string, string> = { enterprise: "Splunk Enterprise", splunk: "Splunk Enterprise", cloud: "Splunk Cloud", hunk: "Hunk", lite: "Splunk Light" };

export type FactGroups = Record<string, [string, string | undefined][]>;

const windowText = (w: unknown) => {
  const m = typeof w === "string" ? /^-(\d+)([dh])$/.exec(w) : null;
  return m ? `${m[1]} ${m[2] === "d" ? "day" : "hour"}${m[1] === "1" ? "" : "s"}` : undefined;
};
const list = (v: unknown) => (Array.isArray(v) ? v.filter((x) => typeof x === "string").join(", ") || undefined : undefined);

/** What a server's catalog objects say beyond the table's columns, by group: the stack
 * built on it (product, licence, KV store, splunkd's health by feature), what its hosts
 * and forwarders sent (events, blocked queues), its deployment client (phone home, app
 * states), and Splunk Cloud, Edge Processor and Stream details. */
export function serverFacts(row: ServerRow): FactGroups {
  const g: FactGroups = { Identity: [], Resources: [], License: [], Data: [], Deployment: [], Service: [] };
  const first = <T,>(f: (e: Entity) => T | undefined, type?: string) => {
    for (const e of row.objects) if (!type || e.type === type) { const v = f(e); if (v !== undefined && v !== null && v !== "") return v; }
    return undefined;
  };
  for (const inst of row.built) {
    const p = (inst.properties ?? {}) as Record<string, unknown>;
    g.Identity.push(["Server name", str(p.serverName)], ["Product", PRODUCT_TYPES[str(p.productType) ?? ""] ?? str(p.productType)], ["Build", str(p.build)]);
    g.License.push(["License state", str(p.licenseState)]);
  }
  const inst = row.objects.find((e) => e.type === "instance");
  if (inst) {
    const o = observed(inst);
    const used = num(o.licenseUsedMB), quota = num(o.licenseQuotaMB);
    if (used !== undefined) g.License.push([licencePool(row) ? "License used today (whole pool)" : "License used today", `${(used / 1024).toFixed(1)} GB${quota ? ` of ${(quota / 1024).toFixed(1)} GB (${Math.round((used / quota) * 100)}%)` : ""}`]);
    const msgs = o.licenseMessages as Record<string, number> | undefined;
    if (msgs && Object.keys(msgs).length) g.License.push(["License messages", Object.entries(msgs).map(([k, n]) => `${k} ×${n}`).join(", ")]);
    const features = o.splunkdFeatures as Record<string, string> | undefined;
    if (features && Object.keys(features).length) g.Resources.push(["splunkd features not green", Object.entries(features).map(([k, c]) => `${k} (${c})`).join("; ")]);
    if (str(o.kvStoreStatus)) g.Resources.push(["KV store", [str(o.kvStoreStatus), str(o.kvStoreEngine)].filter(Boolean).join(", ")]);
    const u = (inst.usage ?? {}) as Record<string, unknown>;
    if (num(u.defaultCertHostCount)) g.Resources.push(["Default certificate seen on (this stack's servers)", `${u.defaultCertHostCount} host${u.defaultCertHostCount === 1 ? "" : "s"}${list(u.defaultCertHosts) ? `: ${list(u.defaultCertHosts)}` : ""}`]);
  }
  // A server a stack reached (a peer, a member): its features as that stack read them.
  if (!g.Resources.some(([l]) => l === "splunkd features not green")) {
    const f = row.objects.map((e) => (e.type === "splunkServer" ? observed(e).healthFeatures as Record<string, string> | undefined : undefined)).find((x) => x && Object.keys(x).length);
    if (f) g.Resources.push(["splunkd features not green", Object.entries(f).map(([k, c]) => `${k} (${c})`).join("; ")]);
  }
  if (row.defaultCertSeenBy?.length) g.Resources.push(["Default certificate", "in use: Splunk's own certificate authority"]);
  const fwd = row.objects.find((e) => e.type === "forwarder");
  if (fwd) {
    const p = props(fwd);
    const kind = { uf: "Universal forwarder", hf: "Heavy forwarder", lwf: "Light forwarder" }[str(p.fwdType) ?? ""] ?? str(p.fwdType);
    g.Identity.push(["Forwarder type", kind], ["Architecture", str(p.arch)]);
  }
  const events = first((e) => num(observed(e).eventCount), "host");
  const hostWin = first((e) => windowText(observed(e).window), "host");
  if (events !== undefined) g.Data.push([`Events seen${hostWin ? ` (${hostWin})` : ""}`, events.toLocaleString()]);
  const blocked = first((e) => {
    const q = (e.usage as Record<string, unknown> | undefined)?.queueBlocked as Record<string, number> | undefined;
    return q && Object.keys(q).length ? { q, w: windowText((e.usage as Record<string, unknown>).queueWindow) } : undefined;
  });
  if (blocked) g.Data.push([`Queues blocked${blocked.w ? ` (${blocked.w})` : ""}`, blockedQueues(row).map(queueText).join(" → ")]);
  g.Data.push(["Stream sourcetypes", first((e) => list(observed(e).sourcetypes), "streamForwarder")]);
  const dc = row.objects.find((e) => e.type === "deploymentClient");
  if (dc) {
    const p = props(dc), o = observed(dc);
    g.Identity.push(["DNS name", str(p.dns)], ["Package", str(p.package)?.replace(/_/g, " ")], ["Machine type", str(p.machineType)]);
    const last = str(o.lastPhoneHome), every = num(o.phoneHomeIntervalSecs);
    if (last) g.Deployment.push(["Last phoned home", `${new Date(last).toISOString().slice(0, 16).replace("T", " ")}${every ? ` (every ${every} s)` : ""}`]);
    const apps = o.apps as Record<string, string> | undefined;
    if (apps && Object.keys(apps).length) g.Deployment.push(["App states", Object.entries(apps).map(([a, s]) => `${a}: ${s}`).join(", ")]);
  }
  const cloud = row.objects.find((e) => e.type === "splunkCloudTenant");
  if (cloud) {
    const p = props(cloud);
    g.Service.push(["Stack", str(p.cloudStack)], ["Region", str(p.ecRegion)], ["Build", str(p.build)]);
  }
  const ep = row.objects.find((e) => e.type === "dmEdgeProcessor");
  if (ep) {
    const p = props(ep);
    g.Service.push(["Processor id", str(p.processorId)], ["Default destination", str(p.defaultDestination)],
      ["HEC", p.hecEnabled === true ? "on" : p.hecEnabled === false ? "off" : undefined],
      ["Forwarder traffic (S2S)", str(p.s2sTls) === "NON_SECURE" ? "not encrypted" : str(p.s2sTls)?.toLowerCase().replace(/_/g, " ")],
      ["Created", str(p.created)?.slice(0, 10)]);
  }
  // Several stacks built on one machine say the same things once each: kept once.
  for (const k of Object.keys(g)) {
    const seen = new Set<string>();
    g[k] = g[k].filter(([l, v]) => v !== undefined && v !== "" && !seen.has(`${l}\u0000${v}`) && Boolean(seen.add(`${l}\u0000${v}`)));
  }
  return g;
}

/** The catalog's inputs by the stack they belong to, worked out once per catalog: every
 * server looks its own up instead of going through every input. */
const inputIndex = new WeakMap<Catalog, Map<string, Entity[]>>();
export function inputsByInstance(catalog: Catalog): Map<string, Entity[]> {
  let m = inputIndex.get(catalog);
  if (!m) {
    m = new Map();
    for (const e of catalog.ofType("input")) if (e.instance) m.set(e.instance, [...(m.get(e.instance) ?? []), e]);
    inputIndex.set(catalog, m);
  }
  return m;
}

const shortHost = (h: string) => h.toLowerCase().split(".")[0];

/** Splunk's queues, in the order data goes through them; output queues (tcpout_*) last. */
const QUEUE_ORDER = ["parsingqueue", "aggqueue", "typingqueue", "rulesetqueue", "indexqueue"];
const QUEUE_SAMPLE_SECS = 30;

/** Queues blocked on the server, in pipeline order, with the share of the window each was
 * blocked (Splunk samples each queue every 30 seconds). */
export function blockedQueues(row: ServerRow): { queue: string; share: number }[] {
  for (const e of row.objects) {
    const u = (e.usage ?? {}) as Record<string, unknown>;
    const q = u.queueBlocked as Record<string, number> | undefined;
    if (!q || !Object.keys(q).length) continue;
    const m = /^-(\d+)([hd])$/.exec(str(u.queueWindow) ?? "-24h");
    const secs = m ? Number(m[1]) * (m[2] === "h" ? 3600 : 86400) : 86400;
    const rank = (n: string) => { const i = QUEUE_ORDER.indexOf(n); return i >= 0 ? i : n.startsWith("tcpout") ? 99 : 50; };
    return Object.entries(q).filter(([, n]) => n > 0)
      .map(([queue, n]) => ({ queue, share: n / (secs / QUEUE_SAMPLE_SECS) }))
      .sort((a, b) => rank(a.queue) - rank(b.queue) || a.queue.localeCompare(b.queue));
  }
  return [];
}
export const queueText = (q: { queue: string; share: number }) => `${q.queue} ${q.share >= 0.01 ? `${Math.round(q.share * 100)}%` : "under 1%"}`;

/** HTTP Event Collector tokens of the stacks built on this server, busiest first. */
export function hecTokens(catalog: Catalog, row: ServerRow): Entity[] {
  const here = new Set(row.built.map((i) => i.id));
  if (!here.size) return [];
  const events = (e: Entity) => num((e.usage as Record<string, unknown> | undefined)?.hecEvents) ?? -1;
  const byInstance = inputsByInstance(catalog);
  return [...here].flatMap((id) => byInstance.get(id) ?? [])
    .filter((e) => props(e).kind === "http")
    .sort((a, b) => events(b) - events(a) || a.name.localeCompare(b.name));
}

/** Splunk's own input kinds in words; modular inputs keep their scheme name. */
export const INPUT_KINDS: Record<string, string> = {
  monitor: "File monitor", batch: "Batch (read and delete)", script: "Scripted", tcp: "TCP", udp: "UDP",
  splunktcp: "Forwarded data (S2S)", "splunktcp-ssl": "Forwarded data (S2S, SSL)", WinEventLog: "Windows event log",
  perfmon: "Performance monitor", fschange: "File change", journald: "journald", http: "HTTP Event Collector",
  WinRegMon: "Windows registry", WinHostMon: "Windows host", WinNetMon: "Windows network", "admon": "Active Directory",
};
export const inputKindLabel = (kind: string) => INPUT_KINDS[kind] ?? kind;

export interface ServerInput {
  input: Entity;
  /** The deployment app it comes in, when a deployment server sends it here. */
  deploymentApp?: string;
}

/** The inputs on a server, by kind: those of the stacks built on it (HEC tokens apart, they
 * have their own group) and those in the deployment apps it is sent. */
export function serverInputs(catalog: Catalog, row: ServerRow): [string, ServerInput[]][] {
  const here = new Set(row.built.map((i) => i.id));
  const managers = new Set(row.managedBy), apps = new Set(row.apps);
  const out: ServerInput[] = [];
  const byInstance = inputsByInstance(catalog);
  for (const e of [...new Set([...here, ...managers])].flatMap((id) => byInstance.get(id) ?? [])) {
    const p = props(e), kind = str(p.kind);
    if (!e.instance || kind === "http") continue;
    const app = str(p.deploymentApp);
    // A deployment app's inputs run on the clients it is sent to, not on the deployment server.
    if (app === undefined) { if (here.has(e.instance)) out.push({ input: e }); }
    else if (managers.has(e.instance) && apps.has(app)) out.push({ input: e, deploymentApp: app });
  }
  const byKind = new Map<string, ServerInput[]>();
  for (const x of out) {
    const k = str(props(x.input).kind) ?? "other";
    byKind.set(k, [...(byKind.get(k) ?? []), x]);
  }
  const label = (x: ServerInput) => x.input.displayName ?? x.input.name;
  return [...byKind.entries()]
    .map(([k, xs]) => [k, xs.sort((a, b) => label(a).localeCompare(label(b)))] as [string, ServerInput[]])
    .sort((a, b) => b[1].length - a[1].length || inputKindLabel(a[0]).localeCompare(inputKindLabel(b[0])));
}

/** Events seen from the server's hosts in their window (the most any stack saw). */
export function eventsSeen(row: ServerRow): number | undefined {
  let n: number | undefined;
  for (const e of row.objects) if (e.type === "host") { const c = num(observed(e).eventCount); if (c !== undefined) n = Math.max(n ?? 0, c); }
  return n;
}

/** License used today as a share of the quota, on a server a stack was built on. */
/** License use is the whole pool's, as the stack's license manager counts it: only the
 * license manager's own row shows it as its own. */
export function licencePool(row: ServerRow): boolean {
  return !row.roles.includes("License manager");
}

export function licencePct(row: ServerRow): number | undefined {
  const inst = row.objects.find((e) => e.type === "instance");
  if (!inst) return undefined;
  const o = observed(inst), used = num(o.licenseUsedMB), quota = num(o.licenseQuotaMB);
  return used !== undefined && quota ? Math.round((used / quota) * 100) : undefined;
}

const KEY_BY_OBJECT = new WeakMap<Catalog, Map<string, string>>();
/** The Servers page row an object belongs to (a host, forwarder, deployment client...), by key. */
export function serverKeyOf(catalog: Catalog, id: string): string | undefined {
  let m = KEY_BY_OBJECT.get(catalog);
  if (!m) {
    m = new Map();
    for (const r of servers(catalog)) for (const o of r.objects) if (!m.has(o.id)) m.set(o.id, r.key);
    KEY_BY_OBJECT.set(catalog, m);
  }
  return m.get(id);
}
