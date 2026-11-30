/**
 * Deployment servers as a topology: each server (by tier), its server classes, the apps
 * they deploy, the clients that get them, and where those apps send data. Read from the
 * catalog's links (class deploys app, app deploys client, client member of class, app
 * deploys input and output group); nothing new is collected.
 */
import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { deploymentNeighbours, tierFacts } from "./tiers";
import { wholeCatalog } from "./stacks";

export interface TopoApp {
  app: Entity;
  /** Clients that get it (the server's record of what it deployed). */
  clients: Entity[];
  /** Clients on which it failed to install. */
  failed: Entity[];
  inputs: Entity[];
  outputs: Entity[];
  /** Received from the upstream deployment server, not managed here. */
  fromUpstream: boolean;
}

export interface TopoClass {
  cls: Entity;
  apps: TopoApp[];
  clients: Entity[];
  /** Clients not phoning home. */
  silent: Entity[];
}

export interface TopoServer {
  id: string;
  name: string;
  /** The deployment servers this stands for: one, or the nodes of a cluster (servers of
   * the same tier serving the same server classes and app versions, from a shared
   * repository). */
  nodes: { id: string; name: string }[];
  tier?: number;
  relaysApps?: boolean;
  upstream?: { id?: string; name: string };
  downstream: { id?: string; name: string }[];
  classes: TopoClass[];
  /** Apps on disk or listed that no server class deploys. */
  unserved: Entity[];
  clients: Entity[];
  silent: Entity[];
  failedInstalls: number;
  outputs: Entity[];
}

const prop = <T,>(e: Entity, k: string) => (e.properties as Record<string, unknown> | undefined)?.[k] as T | undefined;

export const isSilent = (c: Entity) => !!c.health?.checks?.some((x) => x.check === "phoneHome");

export function failedApps(c: Entity): string[] {
  const f = prop<Record<string, unknown>>(c, "appFailures");
  return f && typeof f === "object" ? Object.keys(f) : [];
}

/** Every deployment server of the catalog, top tier first. */
export function topology(catalog: Catalog): TopoServer[] {
  const whole = wholeCatalog(catalog.bundle);
  const servers = new Map<string, TopoServer>();
  const server = (id: string): TopoServer => {
    let s = servers.get(id);
    if (!s) {
      const inst = catalog.bundle.instances.find((i) => i.id === id);
      const t = tierFacts(inst);
      const { upstream, downstream } = deploymentNeighbours(whole, id);
      s = {
        id, name: inst?.name ?? id, nodes: [{ id, name: inst?.name ?? id }], tier: t?.tier, relaysApps: t?.relaysApps, upstream, downstream,
        classes: [], unserved: [], clients: [], silent: [], failedInstalls: 0, outputs: [],
      };
      servers.set(id, s);
    }
    return s;
  };
  // Each object once, however many links name it.
  const unique = (es: (Entity | undefined)[], type: string) => [...new Map(es.filter((e): e is Entity => e?.type === type).map((e) => [e.id, e])).values()];
  const targets = (from: string, edge: string, type: string) =>
    unique(catalog.edgesFrom(from).filter((x) => x.type === edge).map((x) => catalog.byId.get(x.to)), type);

  // An app's clients, inputs and outputs, worked out once however many classes deploy it.
  const appParts = new Map<string, Omit<TopoApp, "app" | "fromUpstream">>();
  const partsOf = (app: Entity) => {
    let p = appParts.get(app.id);
    if (!p) {
      const appClients = targets(app.id, "deploys", "deploymentClient");
      p = {
        clients: appClients,
        failed: appClients.filter((c) => failedApps(c).includes(app.name)),
        inputs: targets(app.id, "deploys", "input"),
        outputs: targets(app.id, "deploys", "outputGroup"),
      };
      appParts.set(app.id, p);
    }
    return p;
  };
  const served = new Set<string>();
  for (const cls of catalog.ofType("serverClass")) {
    const s = server(cls.instance);
    const clients = unique(catalog.edgesTo(cls.id).filter((x) => x.type === "memberOf").map((x) => catalog.byId.get(x.from)), "deploymentClient");
    const apps = targets(cls.id, "deploys", "deploymentApp").map((app): TopoApp => {
      served.add(app.id);
      return { app, ...partsOf(app), fromUpstream: !!prop<string>(app, "receivedFrom") };
    });
    apps.sort((a, b) => a.app.name.localeCompare(b.app.name));
    s.classes.push({ cls, apps, clients, silent: clients.filter(isSilent) });
  }
  for (const app of catalog.ofType("deploymentApp")) {
    const s = server(app.instance);
    if (!served.has(app.id)) s.unserved.push(app);
    for (const o of appParts.get(app.id)?.outputs ?? targets(app.id, "deploys", "outputGroup")) if (!s.outputs.includes(o)) s.outputs.push(o);
  }
  for (const c of catalog.ofType("deploymentClient")) {
    const s = server(c.instance);
    s.clients.push(c);
    if (isSilent(c)) s.silent.push(c);
    s.failedInstalls += failedApps(c).length;
  }
  for (const s of servers.values()) {
    s.classes.sort((a, b) => b.clients.length - a.clients.length || a.cls.name.localeCompare(b.cls.name));
    s.unserved.sort((a, b) => a.name.localeCompare(b.name));
  }
  const list = [...servers.values()].sort((a, b) => (a.tier ?? 99) - (b.tier ?? 99) || a.name.localeCompare(b.name));
  return clustered(list);
}

/** What a server serves: its tier, server classes and app versions. */
function servesKey(s: TopoServer): string {
  const apps = new Set<string>();
  for (const c of s.classes) for (const a of c.apps) apps.add(`${a.app.name}@${prop<string>(a.app, "version") ?? ""}`);
  for (const a of s.unserved) apps.add(`${a.name}@${prop<string>(a, "version") ?? ""}`);
  const classes = s.classes.map((c) => c.cls.name);
  return `${s.tier ?? ""}|${[...new Set(classes)].sort().join(",")}|${[...apps].sort().join(",")}`;
}

/** Servers serving the same classes and apps (a deployment server cluster, behind a load
 * balancer with a shared repository) as one, their clients together. A class only some
 * nodes have (one relaying to a downstream server) does not stop them being one: the
 * classes most of them share decide. */
export function clustered(servers: TopoServer[]): TopoServer[] {
  const shared = (s: TopoServer) => {
    // Classes with clients on every node of a cluster are what matter; leave out classes
    // that only select one downstream deployment server (each node has its own).
    const own = new Set(s.classes.filter((c) => !c.clients.some((x) => prop<string>(x, "deploymentServerInstance"))).map((c) => c.cls.name));
    return servesKey({ ...s, classes: s.classes.filter((c) => own.has(c.cls.name)) });
  };
  const groups = new Map<string, TopoServer[]>();
  for (const s of servers) {
    const key = s.classes.length ? shared(s) : `single:${s.id}`;
    groups.set(key, [...(groups.get(key) ?? []), s]);
  }
  const merged = new Map<string, TopoServer>();
  for (const group of groups.values()) {
    if (group.length < 2) continue;
    const m = mergeNodes(group);
    for (const s of group) merged.set(s.id, m);
  }
  if (!merged.size) return servers;
  const named = (n: { id?: string; name: string }) => (n.id && merged.has(n.id) ? { name: merged.get(n.id)!.name } : n);
  const out: TopoServer[] = [];
  for (const s of servers) {
    const m = merged.get(s.id) ?? s;
    if (out.includes(m)) continue;
    out.push(m);
  }
  for (const s of out) {
    if (s.upstream) s.upstream = named(s.upstream);
    const seen = new Set<string>();
    s.downstream = s.downstream.map(named).filter((d) => !seen.has(d.name) && !!seen.add(d.name));
  }
  return out;
}

function mergeNodes(group: TopoServer[]): TopoServer {
  const [first] = group;
  const names = new Set(group.flatMap((s) => s.classes.map((c) => c.cls.name)));
  const classes: TopoClass[] = [...names].map((name) => {
    const copies = group.map((s) => s.classes.find((c) => c.cls.name === name)).filter((c): c is TopoClass => !!c);
    const apps = copies[0].apps.map((a): TopoApp => {
      const same = copies.map((c) => c.apps.find((x) => x.app.name === a.app.name)).filter((x): x is TopoApp => !!x);
      return { ...a, clients: same.flatMap((x) => x.clients), failed: same.flatMap((x) => x.failed) };
    });
    return { cls: copies[0].cls, apps, clients: copies.flatMap((c) => c.clients), silent: copies.flatMap((c) => c.silent) };
  });
  classes.sort((a, b) => b.clients.length - a.clients.length || a.cls.name.localeCompare(b.cls.name));
  const down = group.flatMap((s) => s.downstream);
  return {
    ...first,
    id: `cluster:${group.map((s) => s.id).join(",")}`,
    name: `Cluster of ${group.map((s) => s.name).join(", ")}`,
    nodes: group.flatMap((s) => s.nodes),
    classes,
    unserved: first.unserved,
    clients: group.flatMap((s) => s.clients),
    silent: group.flatMap((s) => s.silent),
    failedInstalls: group.reduce((n, s) => n + s.failedInstalls, 0),
    downstream: down.filter((d, i) => down.findIndex((x) => x.name === d.name) === i),
    outputs: first.outputs,
  };
}
