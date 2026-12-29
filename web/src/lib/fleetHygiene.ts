/**
 * Forwarder fleet hygiene, for the Deployment page's Fleet tab and the Servers tiles: server
 * classes that match no client, clients in no server class, machines that two deployment
 * servers built here list as their client, forwarders seen sending that no deployment
 * server built here manages, and each deployment server's client count against a threshold.
 * All from what the catalog already holds (server classes, clients, the Servers rows'
 * roles and sameMachine joins); nothing new is collected.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { topology, type TopoServer } from "./deploymentTopology";
import { prop } from "./labels";
import { servers, type ServerRow } from "./servers";

export const DEFAULT_MAX_CLIENTS = 25000;

export interface EmptyClass { cls: Entity; server: TopoServer }
export interface DualManaged { row: ServerRow; managers: { id: string; name: string }[] }
export interface ServerLoad { server: TopoServer; clients: number; over: boolean }

export interface FleetFlags {
  /** Server classes that match no client (warning: serverClassNoClients). */
  emptyClasses: EmptyClass[];
  /** Deployment clients in no server class (info). */
  unclassed: Entity[];
  /** Machines two (or more) deployment servers built here list as their client. */
  dualManaged: DualManaged[];
  /** Forwarders seen sending, with no deployment client role (info; only to a stack a deployment server built here serves). */
  unmanaged: ServerRow[];
  /** Clients per deployment server (a cluster counted together). */
  load: ServerLoad[];
  overloaded: ServerLoad[];
  maxClients: number;
  /** Every flag above, counted once each. */
  total: number;
}

/** Roles that a deployment server does not usually manage (a search head forwards too). */
const SERVER_ROLES = new Set(["Splunk Cloud", "Search head", "SHC captain", "SHC member", "SHC deployer", "Indexer", "Cluster manager", "Cluster peer", "License manager", "Monitoring console", "Deployment server"]);

/** The client-count threshold the build used (health thresholds), else the default. */
export function maxClients(catalog: Catalog): number {
  for (const r of catalog.bundle.ingestionReport ?? []) {
    const v = (r as { connector: string; thresholds?: Record<string, number> }).thresholds?.deploymentServerMaxClients;
    if (r.connector === "health" && typeof v === "number" && Number.isFinite(v) && v > 0) return v;
  }
  return DEFAULT_MAX_CLIENTS;
}

const FLAGS = new WeakMap<Catalog, FleetFlags>();
/** Worked out once per catalog (the Servers page and the Deployment page share it). */
export function fleetFlags(catalog: Catalog): FleetFlags {
  let f = FLAGS.get(catalog);
  if (!f) FLAGS.set(catalog, (f = buildFlags(catalog)));
  return f;
}

function buildFlags(catalog: Catalog): FleetFlags {
  const topo = topology(catalog);
  const limit = maxClients(catalog);
  const empty: FleetFlags = { emptyClasses: [], unclassed: [], dualManaged: [], unmanaged: [], load: [], overloaded: [], maxClients: limit, total: 0 };
  if (!topo.length) return empty;

  // A class with no client: only where the clients were read (the build counted them), so a
  // build without the clients part flags nothing.
  const emptyClasses: EmptyClass[] = [];
  for (const s of topo) {
    for (const c of s.classes) {
      if (c.clients.length) continue;
      // Only where the build counted (clientCount 0): what the build raised serverClassNoClients
      // on, so every row here is a health finding too.
      if (prop<number>(c.cls, "clientCount") === 0) emptyClasses.push({ cls: c.cls, server: s });
    }
  }

  const memberOf = (c: Entity) => catalog.edgesFrom(c.id).some((x) => x.type === "memberOf");
  const unclassed = catalog.ofType("deploymentClient").filter((c) => !(prop<string[]>(c, "serverClasses") ?? []).length && !memberOf(c));

  // Deployment servers of one cluster share their clients: a machine on two nodes is not managed twice.
  const clusterOf = new Map<string, string>();
  for (const s of topo) for (const n of s.nodes) clusterOf.set(n.id, s.id);
  const nameOf = (id: string) => catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;
  const rows = servers(catalog);
  const dualManaged: DualManaged[] = [];
  const unmanaged: ServerRow[] = [];
  // The stacks a deployment server built here serves: those that know of its machine (it
  // forwards its own logs there, or a stack is built on it), and those its clients send to.
  // A forwarder is called unmanaged only when a stack it sends to has one; a stack with no
  // deployment server built says nothing about how its forwarders are managed.
  const dsIds = new Set(clusterOf.keys());
  const sendsTo = (r: ServerRow) => [...new Set(r.objects.filter((o) => o.type === "forwarder").map((o) => o.instance))];
  const served = new Set<string>();
  for (const r of rows) {
    if (r.built.some((b) => dsIds.has(b.id))) for (const st of r.stacks) served.add(st);
    if (r.managedBy.some((id) => dsIds.has(id))) for (const st of sendsTo(r)) served.add(st);
  }
  for (const r of rows) {
    const groups = new Set(r.managedBy.map((id) => clusterOf.get(id) ?? id));
    if (groups.size >= 2) dualManaged.push({ row: r, managers: r.managedBy.map((id) => ({ id, name: nameOf(id) })) });
    const to = sendsTo(r);
    if (to.length && to.some((st) => served.has(st)) && !r.roles.includes("Deployment client") && !r.roles.some((x) => SERVER_ROLES.has(x)) && !r.built.length) unmanaged.push(r);
  }

  const load = topo.map((s): ServerLoad => {
    // A machine listed twice (under two nodes of a cluster) is one client.
    const clients = new Set(s.clients.map((c) => c.name)).size;
    return { server: s, clients, over: clients > limit };
  });
  const overloaded = load.filter((l) => l.over);
  return {
    emptyClasses, unclassed, dualManaged, unmanaged, load, overloaded, maxClients: limit,
    total: emptyClasses.length + unclassed.length + dualManaged.length + unmanaged.length + overloaded.length,
  };
}

/** Investigation SPL for a deployment server's phone-home rate: run on the deployment server itself
 * (its own _internal), counts only. */
export const PHONE_HOME_SPL =
  "index=_internal sourcetype=splunkd_access uri_path=\"*/phonehome/*\" | timechart span=1m count AS phone_homes | stats avg(phone_homes) AS avg_per_minute max(phone_homes) AS max_per_minute";
