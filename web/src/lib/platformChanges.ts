/**
 * Platform changes between builds (Changes, Platform tab): version moves, Splunk servers
 * added and removed by role, role changes, forwarders and deployment clients new and gone,
 * and server class membership. Worked out from the changes the builds kept: the settings
 * before and after of modified machines, and the objects added and removed. Measurements
 * (ingest, licence use) are not versioned, so they are not here.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { listChange, type RangeChanges, type RemovedRecord } from "./changes";
import { csvCell } from "./csv";
import { inOrder } from "./order";

/** The machine types the Platform view sums up. */
export const PLATFORM_TYPES: ReadonlySet<string> = new Set(["splunkServer", "forwarder", "deploymentClient", "streamForwarder"]);
/** Fleet members: new or gone rather than grouped by role. */
const FLEET_TYPES: ReadonlySet<string> = new Set(["forwarder", "deploymentClient", "streamForwarder"]);
/** Where a machine's Splunk version is kept: servers and forwarders, deployment clients. */
const VERSION_KEYS: ReadonlySet<string> = new Set(["properties.version", "properties.splunkVersion"]);

/** Splunk's server_roles, named as on the Servers page; other roles keep their own name. */
const ROLE_LABELS: Record<string, string> = {
  search_head: "Search head",
  cluster_search_head: "Search head",
  shc_member: "SHC member",
  shc_captain: "SHC captain",
  shc_deployer: "SHC deployer",
  indexer: "Indexer",
  search_peer: "Search peer",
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
  kv_store: "KV store",
};

export const roleLabel = (role: string): string => ROLE_LABELS[role] ?? role;

/** Role names as labels, each once (indexer and search_peer stay apart: a peer is a member). */
export function roleLabels(roles: readonly unknown[]): string[] {
  return [...new Set(roles.map((r) => roleLabel(String(r))))].sort(inOrder);
}

/** A machine named in the view: as it is now, or as the build that removed it listed it. */
export interface MachineRef {
  id: string;
  type: string;
  name: string;
  stack: string;
  /** Still in the catalog (a link opens it). */
  present: boolean;
}

export interface VersionMove {
  from: string;
  to: string;
  items: MachineRef[];
}

export interface RoleGroup {
  role: string;
  added: MachineRef[];
  removed: MachineRef[];
}

export interface RoleChange {
  machine: MachineRef;
  gained: string[];
  lost: string[];
}

export interface ClassChange {
  serverClass: string;
  joined: MachineRef[];
  left: MachineRef[];
}

export interface PlatformChanges {
  versionMoves: VersionMove[];
  /** Splunk servers (search heads, indexers, peers, members...) added and removed, by role. */
  servers: RoleGroup[];
  /** Servers that stayed but gained or lost roles. */
  roleChanges: RoleChange[];
  /** Forwarders, deployment clients and Stream forwarders new and gone. */
  fleet: { added: MachineRef[]; removed: MachineRef[] };
  serverClasses: ClassChange[];
  /** Modified machines whose settings before and after were not kept (a public catalog, or
   * more modified objects than a build keeps details of): their moves are not counted. */
  noDetails: number;
  /** Removed servers or clients listed without their roles or server classes (older builds). */
  ungrouped: number;
}

const NONE = "(none)";
const UNKNOWN_ROLES = "(roles not kept)";

function versionText(v: unknown): string {
  if (v === null || v === undefined || v === "") return NONE;
  return String(v);
}

/** The view over a range of builds (combineChanges' result). */
export function platformChanges(catalog: Catalog, changes: RangeChanges): PlatformChanges {
  const stackOf = (id: string) => id.split(":", 1)[0];
  const ref = (id: string, rec?: RemovedRecord): MachineRef => {
    const e = catalog.byId.get(id);
    if (e) return { id, type: e.type, name: e.displayName ?? e.name, stack: e.instance, present: true };
    const [, type = "", ...rest] = id.split(":");
    return { id, type: rec?.type ?? type, name: rec?.displayName ?? rec?.name ?? rest.join(":"), stack: stackOf(id), present: false };
  };
  const typeOf = (id: string) => catalog.byId.get(id)?.type ?? id.split(":")[1] ?? "";
  const propsOf = (e: Entity | undefined) => (e?.properties ?? {}) as Record<string, unknown>;

  const moves = new Map<string, VersionMove>();
  const roleChanges: RoleChange[] = [];
  const classes = new Map<string, ClassChange>();
  const cls = (name: string) => {
    let c = classes.get(name);
    if (!c) classes.set(name, (c = { serverClass: name, joined: [], left: [] }));
    return c;
  };
  let noDetails = 0;
  for (const id of changes.modified) {
    const type = typeOf(id);
    if (!PLATFORM_TYPES.has(type)) continue;
    const rows = changes.details[id];
    if (!rows) { noDetails++; continue; }
    const m = ref(id);
    for (const r of rows) {
      if (VERSION_KEYS.has(r.key)) {
        const from = versionText(r.before), to = versionText(r.after);
        if (from === to) continue;
        const k = `${from}|${to}`;
        let mv = moves.get(k);
        if (!mv) moves.set(k, (mv = { from, to, items: [] }));
        mv.items.push(m);
      } else if (r.key === "properties.roles" && type === "splunkServer") {
        const items = listChange(r);
        if (!items) continue;
        // A label kept through another role (cluster_slave and cluster_peer) is no change.
        const gained = roleLabels(items.added), lost = roleLabels(items.removed);
        const g = gained.filter((x) => !lost.includes(x)), l = lost.filter((x) => !gained.includes(x));
        if (g.length || l.length) roleChanges.push({ machine: m, gained: g, lost: l });
      } else if (r.key === "properties.serverClasses") {
        const items = listChange(r);
        for (const c of items?.added ?? []) cls(String(c)).joined.push(m);
        for (const c of items?.removed ?? []) cls(String(c)).left.push(m);
      }
    }
  }

  const roles = new Map<string, RoleGroup>();
  const role = (name: string) => {
    let g = roles.get(name);
    if (!g) roles.set(name, (g = { role: name, added: [], removed: [] }));
    return g;
  };
  const fleet: PlatformChanges["fleet"] = { added: [], removed: [] };
  let ungrouped = 0;
  for (const id of changes.added) {
    const e = catalog.byId.get(id);
    const type = e?.type ?? typeOf(id);
    if (!PLATFORM_TYPES.has(type)) continue;
    const m = ref(id);
    const p = propsOf(e);
    if (FLEET_TYPES.has(type)) fleet.added.push(m);
    if (type === "splunkServer") {
      const rs = Array.isArray(p.roles) ? roleLabels(p.roles) : [];
      for (const r of rs.length ? rs : [NONE]) role(r).added.push(m);
    }
    if (type === "deploymentClient" && Array.isArray(p.serverClasses)) for (const c of p.serverClasses) cls(String(c)).joined.push(m);
  }
  for (const rec of changes.removed) {
    if (!PLATFORM_TYPES.has(rec.type)) continue;
    const m = ref(rec.id, rec);
    if (FLEET_TYPES.has(rec.type)) fleet.removed.push(m);
    if (rec.type === "splunkServer") {
      if (!rec.roles) ungrouped++;
      const rs = rec.roles ? roleLabels(rec.roles) : [UNKNOWN_ROLES];
      for (const r of rs.length ? rs : [NONE]) role(r).removed.push(m);
    }
    if (rec.type === "deploymentClient") {
      if (!rec.serverClasses) ungrouped++;
      for (const c of rec.serverClasses ?? []) cls(c).left.push(m);
    }
  }

  const byName = (a: MachineRef, b: MachineRef) => inOrder(a.name, b.name) || inOrder(a.id, b.id);
  for (const mv of moves.values()) mv.items.sort(byName);
  for (const g of roles.values()) { g.added.sort(byName); g.removed.sort(byName); }
  for (const c of classes.values()) { c.joined.sort(byName); c.left.sort(byName); }
  fleet.added.sort(byName); fleet.removed.sort(byName);
  roleChanges.sort((a, b) => byName(a.machine, b.machine));
  return {
    // The biggest move first: a fleet upgrade is the first line.
    versionMoves: [...moves.values()].sort((a, b) => b.items.length - a.items.length || inOrder(a.from, b.from) || inOrder(a.to, b.to)),
    servers: [...roles.values()].sort((a, b) => inOrder(a.role, b.role)),
    roleChanges,
    fleet,
    serverClasses: [...classes.values()].sort((a, b) => inOrder(a.serverClass, b.serverClass)),
    noDetails,
    ungrouped,
  };
}

/** Whether there is anything to show. */
export const platformEmpty = (p: PlatformChanges): boolean =>
  !p.versionMoves.length && !p.servers.length && !p.roleChanges.length && !p.fleet.added.length && !p.fleet.removed.length && !p.serverClasses.length;

/** Version moves summed up by machine type: "3 forwarders, 1 Splunk server". */
export function countByType(items: readonly MachineRef[]): [string, number][] {
  const m = new Map<string, number>();
  for (const x of items) m.set(x.type, (m.get(x.type) ?? 0) + 1);
  return [...m].sort((a, b) => b[1] - a[1] || inOrder(a[0], b[0]));
}

/** Every line of the view as CSV rows: change, machine, type, stack, before, after. */
export function platformCsv(p: PlatformChanges, stackName: (id: string) => string = (s) => s): string {
  const out: string[][] = [["Change", "Machine", "Type", "Stack", "Before", "After"]];
  const row = (change: string, m: MachineRef, before = "", after = "") => out.push([change, m.name, m.type, stackName(m.stack), before, after]);
  for (const mv of p.versionMoves) for (const m of mv.items) row("Version", m, mv.from, mv.to);
  for (const g of p.servers) {
    for (const m of g.added) row("Server added", m, "", g.role);
    for (const m of g.removed) row("Server removed", m, g.role, "");
  }
  for (const c of p.roleChanges) row("Roles", c.machine, c.lost.join("; "), c.gained.join("; "));
  for (const m of p.fleet.added) row("New", m);
  for (const m of p.fleet.removed) row("Gone", m);
  for (const c of p.serverClasses) {
    for (const m of c.joined) row("Joined server class", m, "", c.serverClass);
    for (const m of c.left) row("Left server class", m, c.serverClass, "");
  }
  return out.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}
