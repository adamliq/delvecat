/**
 * Models behind the deployment page's views: apps by server (versions, drift, failures),
 * flows from server to index, and one host's path. Built from the topology; nothing new
 * is collected.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { TopoServer } from "./deploymentTopology";

const prop = <T,>(e: Entity, k: string) => (e.properties as Record<string, unknown> | undefined)?.[k] as T | undefined;

/** A server's name as the views show it: a cluster by its nodes. */
export const serverLabel = (s: TopoServer) => (s.nodes.length > 1 ? `Cluster of ${s.nodes.map((n) => n.name).join(", ")}` : s.name);

// --- Apps by server -------------------------------------------------------------------------

export interface MatrixCell {
  version?: string;
  /** Clients that get it from this server. */
  clients: number;
  failed: number;
  /** A server class deploys it (otherwise it is only on disk or listed). */
  served: boolean;
  entity: Entity;
}

export type CellState = "failed" | "drift" | "unused" | "ok";

export interface MatrixRow {
  name: string;
  cells: Map<string, MatrixCell>;
  /** The version the top-most server holding it has; others are compared with it. */
  reference?: string;
  /** A version other than the reference, a failed install or an app no class deploys. */
  differs: boolean;
}

export function cellState(c: MatrixCell, reference: string | undefined): CellState {
  if (c.failed) return "failed";
  if (c.version !== reference) return "drift";
  return c.served ? "ok" : "unused";
}

/** One row per app name, one cell per server holding it; servers top tier first. */
export function appMatrix(servers: TopoServer[]): MatrixRow[] {
  const rows = new Map<string, Map<string, MatrixCell>>();
  for (const s of servers) {
    const add = (app: Entity, clients: number, failed: number, served: boolean) => {
      const row = rows.get(app.name) ?? new Map<string, MatrixCell>();
      if (!row.has(s.id)) row.set(s.id, { version: prop<string>(app, "version"), clients, failed, served, entity: app });
      rows.set(app.name, row);
    };
    // An app's clients are its own (whichever classes brought it), so once per server.
    for (const c of s.classes) for (const a of c.apps) add(a.app, a.clients.length, a.failed.length, true);
    for (const a of s.unserved) add(a, 0, 0, false);
  }
  return [...rows.entries()]
    .map(([name, cells]) => {
      const reference = servers.map((s) => cells.get(s.id)?.version).find(Boolean);
      return { name, cells, reference, differs: [...cells.values()].some((c) => cellState(c, reference) !== "ok") };
    })
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
}

// --- Flows ---------------------------------------------------------------------------------

export interface FlowNode { key: string; label: string; col: number; value: number }
export interface FlowLink { from: string; to: string; value: number }

/** Columns kept before the rest is grouped as Other, by column. */
const TOP_WITH_CLASSES = [Infinity, 14, 18, 14];
const TOP_WITHOUT = [Infinity, 18, 14];
export const OTHER = "Other";

/**
 * Hosts flowing server → server class → app → index (or server → app → index without
 * classes, for many servers at once, whose classes are too many to tell apart). The
 * largest of each column are kept, the rest grouped as Other. An app's hosts are split
 * evenly between the indexes its inputs write to.
 */
export function buildFlow(servers: TopoServer[], withClasses = true): { columns: string[]; nodes: FlowNode[]; links: FlowLink[] } {
  const columns = withClasses ? ["Deployment server", "Server class", "App", "Index"] : ["Deployment server", "App", "Index"];
  const top = withClasses ? TOP_WITH_CLASSES : TOP_WITHOUT;
  const raw = new Map<string, number>(); // "col\u0000from\u0000to" -> hosts
  const add = (col: number, from: string, to: string, v: number) => {
    if (!v) return;
    const k = `${col}\u0000${from}\u0000${to}`;
    raw.set(k, (raw.get(k) ?? 0) + v);
  };
  const indexes = (inputs: Entity[]) => [...new Set(inputs.map((i) => prop<string>(i, "index") ?? "main"))];
  for (const s of servers) {
    const server = serverLabel(s);
    const seen = new Set<string>();
    for (const c of s.classes) {
      if (withClasses) add(0, server, c.cls.name, c.clients.length);
      for (const a of c.apps) {
        const ix = indexes(a.inputs);
        if (withClasses) {
          add(1, c.cls.name, a.app.name, c.clients.length);
          for (const i of ix) add(2, a.app.name, i, c.clients.length / ix.length);
        } else if (!seen.has(a.app.name)) {
          seen.add(a.app.name);
          add(0, server, a.app.name, a.clients.length);
          for (const i of ix) add(1, a.app.name, i, a.clients.length / ix.length);
        }
      }
    }
  }
  const totals = columns.map(() => new Map<string, number>());
  for (const [k, v] of raw) {
    const [c, from, to] = k.split("\u0000");
    const col = Number(c);
    totals[col].set(from, (totals[col].get(from) ?? 0) + v);
    totals[col + 1].set(to, (totals[col + 1].get(to) ?? 0) + v);
  }
  const keep = totals.map((t, col) => new Set([...t.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, top[col]).map(([n]) => n)));
  const key = (col: number, n: string) => `${col}:${keep[col].has(n) ? n : OTHER}`;
  const links = new Map<string, FlowLink>();
  for (const [k, v] of raw) {
    const [c, from, to] = k.split("\u0000");
    const col = Number(c);
    const f = key(col, from), t = key(col + 1, to);
    const l = links.get(`${f}>${t}`) ?? { from: f, to: t, value: 0 };
    l.value += v;
    links.set(`${f}>${t}`, l);
  }
  const out = new Map<string, number>(), inn = new Map<string, number>();
  for (const l of links.values()) {
    out.set(l.from, (out.get(l.from) ?? 0) + l.value);
    inn.set(l.to, (inn.get(l.to) ?? 0) + l.value);
  }
  const nodes: FlowNode[] = [...new Set([...out.keys(), ...inn.keys()])].map((k) => ({
    key: k, label: k.slice(k.indexOf(":") + 1), col: Number(k.slice(0, k.indexOf(":"))), value: Math.max(out.get(k) ?? 0, inn.get(k) ?? 0),
  }));
  nodes.sort((a, b) => a.col - b.col || (a.label === OTHER ? 1 : b.label === OTHER ? -1 : b.value - a.value || a.label.localeCompare(b.label)));
  const order = new Map(nodes.map((n, i) => [n.key, i]));
  const sorted = [...links.values()].sort((a, b) => order.get(a.from)! - order.get(b.from)! || order.get(a.to)! - order.get(b.to)!);
  return { columns, nodes, links: sorted };
}

// --- One host's path -------------------------------------------------------------------------

export interface HostPathModel {
  /** Its deployment server; for a cluster, with the node it phones. */
  server: string;
  classes: Entity[];
  apps: Entity[];
  inputs: Entity[];
  outputs: Entity[];
}

export function hostPath(catalog: Catalog, servers: TopoServer[], host: Entity): HostPathModel {
  const s = servers.find((x) => x.nodes.some((n) => n.id === host.instance));
  const uniq = (es: (Entity | undefined)[], type: string) => [...new Map(es.filter((e): e is Entity => e?.type === type).map((e) => [e.id, e])).values()];
  const classes = uniq(catalog.edgesFrom(host.id).filter((x) => x.type === "memberOf").map((x) => catalog.byId.get(x.to)), "serverClass");
  const apps = uniq(catalog.edgesTo(host.id).filter((x) => x.type === "deploys").map((x) => catalog.byId.get(x.from)), "deploymentApp");
  const from = (a: Entity) => catalog.edgesFrom(a.id).filter((x) => x.type === "deploys").map((x) => catalog.byId.get(x.to));
  const inputs = uniq(apps.flatMap(from), "input");
  const outputs = uniq(apps.flatMap(from), "outputGroup");
  const via = s?.nodes.find((n) => n.id === host.instance)?.name;
  const server = !s ? host.instance : s.nodes.length > 1 ? `${serverLabel(s)} (via ${via})` : s.name;
  return { server, classes, apps, inputs, outputs };
}
