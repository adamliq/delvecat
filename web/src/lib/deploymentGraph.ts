/**
 * The deployment topology as a graph to explore one hop at a time: deployment servers (by
 * tier, a server passing apps to the next tier linked to it), their server classes, the
 * apps those deploy, the clients that get them, and what the apps hold (inputs, output
 * groups). Built from the catalog's links; nothing new is collected.
 *
 * A deployment server is an instance, not an object of the catalog: it stands in the graph
 * as an object of type "deploymentServer" with the id "deploymentServer:<instance>".
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { GraphModel, Neighbour } from "./graphModel";
import { searchPath } from "./routes";
import { wholeCatalog } from "./stacks";
import { deploymentNeighbours, tierFacts } from "./tiers";

export const SERVER = "deploymentServer";
export const serverId = (instance: string) => `${SERVER}:${instance}`;
const STAGE: Record<string, string> = {
  [SERVER]: "server", serverClass: "class", deploymentApp: "app", deploymentClient: "client",
  input: "content", outputGroup: "content",
};
export const isServer = (e: Entity) => (e.type as string) === SERVER;
const prop = <T,>(e: Entity, k: string) => (e.properties as Record<string, unknown> | undefined)?.[k] as T | undefined;

/** The deployment servers: instances with server classes or deployment apps. */
export function serverInstances(catalog: Catalog): string[] {
  const ids = new Set<string>();
  for (const e of catalog.ofType("serverClass")) ids.add(e.instance);
  for (const e of catalog.ofType("deploymentApp")) ids.add(e.instance);
  return [...ids];
}

const servers = new WeakMap<Catalog, Map<string, Entity>>();
export function server(catalog: Catalog, instance: string): Entity | undefined {
  let m = servers.get(catalog);
  if (!m) { m = new Map(); servers.set(catalog, m); }
  if (!m.has(instance)) {
    const inst = catalog.bundle.instances.find((i) => i.id === instance);
    if (!inst && !serverInstances(catalog).includes(instance)) return undefined;
    const t = tierFacts(inst);
    const clients = catalog.ofType("deploymentClient").filter((c) => c.instance === instance).length;
    m.set(instance, {
      id: serverId(instance), type: SERVER as Entity["type"], name: inst?.name ?? instance, instance, product: "deploymentServer",
      properties: { ...(inst?.properties ?? {}), ...(t?.tier !== undefined ? { tier: t.tier } : {}), clients },
    } as unknown as Entity);
  }
  return m.get(instance);
}

/** A deployment object's links: a server's classes, apps and tiers; a class, app or client's
 * server, and the deploys and memberOf links. */
export function deploymentLinks(catalog: Catalog, id: string): Neighbour[] {
  const out: Neighbour[] = [];
  const seen = new Set<string>();
  const add = (e: Entity | undefined, source: string, target: string, kind: string) => {
    if (!e || e.id === id || !STAGE[e.type] || seen.has(e.id)) return;
    seen.add(e.id);
    out.push({ entity: e, link: { source, target, kind } });
  };
  if (id.startsWith(`${SERVER}:`)) {
    const instance = id.slice(SERVER.length + 1);
    for (const c of catalog.ofType("serverClass")) if (c.instance === instance) add(c, id, c.id, "has");
    // Apps on the server that no class deploys.
    const deployed = new Set(catalog.ofType("serverClass").filter((c) => c.instance === instance)
      .flatMap((c) => catalog.edgesFrom(c.id).filter((x) => x.type === "deploys").map((x) => x.to)));
    for (const a of catalog.ofType("deploymentApp")) if (a.instance === instance && !deployed.has(a.id)) add(a, id, a.id, "holds");
    const { upstream, downstream } = deploymentNeighbours(wholeCatalog(catalog.bundle), instance);
    if (upstream?.id) add(server(catalog, upstream.id), serverId(upstream.id), id, "passes apps to");
    for (const d of downstream) if (d.id) add(server(catalog, d.id), id, serverId(d.id), "passes apps to");
    return out;
  }
  const self = catalog.byId.get(id);
  if (!self) return out;
  if (self.type === "serverClass") add(server(catalog, self.instance), serverId(self.instance), id, "has");
  if (self.type === "deploymentApp" && !catalog.edgesTo(id).some((x) => x.type === "deploys" && catalog.byId.get(x.from)?.type === "serverClass")) {
    add(server(catalog, self.instance), serverId(self.instance), id, "holds");
  }
  for (const x of catalog.edgesFrom(id)) if (x.type === "deploys" || x.type === "memberOf") add(catalog.byId.get(x.to), id, x.to, x.type);
  for (const x of catalog.edgesTo(id)) if (x.type === "deploys" || x.type === "memberOf") add(catalog.byId.get(x.from), x.from, id, x.type);
  // A client that is itself a deployment server: the next tier.
  if (self.type === "deploymentClient") {
    const ds = prop<string>(self, "deploymentServerInstance");
    if (ds) add(server(catalog, ds), id, serverId(ds), "is");
  }
  return out;
}

/** How many clients: a server's, a class's members, an app's. */
function weightOf(e: Entity): number {
  if (isServer(e)) return prop<number>(e, "clients") ?? 0;
  return 0;
}

const counts = new WeakMap<Catalog, Map<string, number>>();
function clientsOf(catalog: Catalog, e: Entity): number {
  let m = counts.get(catalog);
  if (!m) { m = new Map(); counts.set(catalog, m); }
  if (!m.has(e.id)) {
    const n = e.type === "serverClass"
      ? catalog.edgesTo(e.id).filter((x) => x.type === "memberOf").length
      : e.type === "deploymentApp" ? catalog.edgesFrom(e.id).filter((x) => x.type === "deploys" && catalog.byId.get(x.to)?.type === "deploymentClient").length
        : isServer(e) ? prop<number>(e, "clients") ?? 0 : 0;
    m.set(e.id, n);
  }
  return m.get(e.id)!;
}

/** The deployment model; it counts clients against the catalog it is made for. */
export function deploymentModel(catalog: Catalog): GraphModel {
  const weight = (e: Entity) => (isServer(e) ? weightOf(e) : clientsOf(catalog, e));
  return {
    name: "Deployment",
    stages: [
      { id: "server", label: "Deployment servers", x: 0.08, shape: "diamond", color: "var(--viz-b, #6250d6)" },
      { id: "class", label: "Server classes", x: 0.3, shape: "square", color: "var(--viz-slot-3, #1baf7a)" },
      { id: "app", label: "Apps", x: 0.52, shape: "circle", color: "var(--viz-slot-1, #2a78d6)" },
      { id: "client", label: "Clients", x: 0.74, shape: "triangle", color: "var(--viz-slot-2, #eb6834)" },
      { id: "content", label: "Inputs and outputs", x: 0.93, shape: "hexagon", color: "var(--viz-neutral, #9aa1ab)" },
    ],
    sizedStage: "app",
    sizeText: "apps: how many clients get them (log scale, full size at 1,000)",
    sizeRef: 1000,
    stageOf: (e) => STAGE[e.type],
    neighbours: deploymentLinks,
    resolve: (c, id) => (id.startsWith(`${SERVER}:`) ? server(c, id.slice(SERVER.length + 1)) : undefined),
    startObject: (c) => {
      // The top tier's server (the one others take apps from), else the one with most clients.
      const list = serverInstances(c).map((i) => server(c, i)!).filter(Boolean);
      return list.sort((a, b) => (prop<number>(a, "tier") ?? 99) - (prop<number>(b, "tier") ?? 99) || weightOf(b) - weightOf(a))[0];
    },
    startable: (c, q) => {
      const t = q.trim().toLowerCase();
      if (t.length < 2) return [];
      const found: Entity[] = serverInstances(c).map((i) => server(c, i)!).filter((s) => s.name.toLowerCase().includes(t));
      for (const e of c.entities) {
        if (found.length >= 40) break;
        if (STAGE[e.type] && (e.displayName ?? e.name).toLowerCase().includes(t)) found.push(e);
      }
      const order = ["server", "class", "app", "client", "content"];
      return found.sort((a, b) => order.indexOf(STAGE[a.type]) - order.indexOf(STAGE[b.type])).slice(0, 10);
    },
    weightOf: weight,
    weightText: (e) => {
      const n = weight(e);
      return n ? `${n.toLocaleString()} client${n === 1 ? "" : "s"}` : undefined;
    },
    pageOf: (e) => (isServer(e) ? searchPath({ instance: e.instance }) : undefined),
    typeName: (e) => (isServer(e) ? (prop<number>(e, "tier") !== undefined ? `Deployment server, tier ${prop<number>(e, "tier")}` : "Deployment server") : undefined),
    searchHint: "Start from a deployment server, server class, app or client…",
    // Tiers step right: a server taking apps from another sits after it.
    xOf: (e) => (isServer(e) ? 0.04 + 0.1 * Math.max(0, (prop<number>(e, "tier") ?? 1) - 1) : undefined),
    // A client is a member of a class; apps go from the class to it.
    reversed: (kind) => kind === "memberOf",
    sizeFilter: { label: "Smallest apps shown", any: "Any number of clients", values: [10, 100, 1000], option: (v) => `Apps on ${v}+ clients` },
  };
}

/** Whether an object is part of the deployment topology (for "Show in graph"). */
export const inDeployment = (e: Entity) => ["serverClass", "deploymentApp", "deploymentClient"].includes(e.type);
