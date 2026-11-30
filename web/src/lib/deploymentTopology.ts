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
        id, name: inst?.name ?? id, tier: t?.tier, relaysApps: t?.relaysApps, upstream, downstream,
        classes: [], unserved: [], clients: [], silent: [], failedInstalls: 0, outputs: [],
      };
      servers.set(id, s);
    }
    return s;
  };
  const targets = (from: string, edge: string, type: string) =>
    catalog.edgesFrom(from).filter((x) => x.type === edge).map((x) => catalog.byId.get(x.to)).filter((e): e is Entity => e?.type === type);

  const served = new Set<string>();
  for (const cls of catalog.ofType("serverClass")) {
    const s = server(cls.instance);
    const clients = catalog.edgesTo(cls.id).filter((x) => x.type === "memberOf")
      .map((x) => catalog.byId.get(x.from)).filter((e): e is Entity => e?.type === "deploymentClient");
    const apps = targets(cls.id, "deploys", "deploymentApp").map((app): TopoApp => {
      served.add(app.id);
      const appClients = targets(app.id, "deploys", "deploymentClient");
      return {
        app,
        clients: appClients,
        failed: appClients.filter((c) => failedApps(c).includes(app.name)),
        inputs: targets(app.id, "deploys", "input"),
        outputs: targets(app.id, "deploys", "outputGroup"),
        fromUpstream: !!prop<string>(app, "receivedFrom"),
      };
    });
    apps.sort((a, b) => a.app.name.localeCompare(b.app.name));
    s.classes.push({ cls, apps, clients, silent: clients.filter(isSilent) });
  }
  for (const app of catalog.ofType("deploymentApp")) {
    const s = server(app.instance);
    if (!served.has(app.id)) s.unserved.push(app);
    for (const o of targets(app.id, "deploys", "outputGroup")) if (!s.outputs.includes(o)) s.outputs.push(o);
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
  return [...servers.values()].sort((a, b) => (a.tier ?? 99) - (b.tier ?? 99) || a.name.localeCompare(b.name));
}
