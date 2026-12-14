/**
 * Forwarding tiers: the hops data takes from the machines that collect it to where it is
 * indexed, for example universal forwarders → two heavy forwarders → Splunk Cloud.
 *
 * Hops come from what Splunk saw (each receiver's tcpin_connections metrics, kept on the
 * forwarder as `receivers`, and each sender's own tcpout_connections, kept as
 * `destinations`) and from configuration (outputs.conf of an instance, or of deployment
 * apps, which their clients send by). Nothing new is collected.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { prop } from "./labels";


export type NodeKind = "universal" | "light" | "heavy" | "instance" | "indexer" | "cloud" | "receiver";

export interface FwdNode {
  key: string;
  name: string;
  kind: NodeKind;
  /** The catalog objects that stand for it (forwarders, deployment clients). */
  entities: Entity[];
  /** Splunk Cloud stack, for a Splunk Cloud destination. */
  stack?: string;
}

export interface Hop {
  from: string;
  to: string;
  /** Seen in metrics, or only configured in outputs.conf. */
  seen: boolean;
  configured: boolean;
  /** Configured in a group that is not the default: only events a transform routes there
   * (_TCP_ROUTING) go, so it is not a forwarding tier. */
  routedOnly?: boolean;
  kb24h?: number;
  ssl?: boolean | null;
  ack?: boolean | null;
}

export interface Route {
  /** The layers after the sources: each the set of node keys data reaches next. */
  layers: string[][];
  sources: FwdNode[];
}

export interface Forwarding {
  nodes: Map<string, FwdNode>;
  hops: Hop[];
  /** Nodes that receive and send on: heavy forwarders and intermediate forwarders. */
  intermediates: FwdNode[];
  /** Intermediate tiers on the longest route (0: forwarders send straight to indexers). */
  tiers: number;
  routes: Route[];
  /** Tier of each node: 0 for sources, 1 for the first intermediate layer, and so on. */
  tierOf: Map<string, number>;
  loops: string[];
}

const CLOUD = /(?:^|\.)([a-z0-9-]+)\.splunkcloud\.com$/i;
const short = (s: string) => s.trim().toLowerCase().replace(/:\d+$/, "");

/** A Splunk Cloud stack from a receiver's name: inputs.acme.splunkcloud.com,
 * idx-i-0a1.acme.splunkcloud.com and inputs1.acme.splunkcloud.com are all "acme". */
export function cloudStack(host: string): string | undefined {
  const m = short(host).match(CLOUD);
  if (!m) return undefined;
  const parts = short(host).replace(/\.splunkcloud\.com$/, "").split(".");
  return parts.length > 1 ? parts[parts.length - 1] : /^inputs\d*$/.test(parts[0]) ? undefined : parts[0];
}

function kindOf(fwdType: string | undefined): NodeKind {
  const t = (fwdType ?? "").toLowerCase();
  return t === "uf" ? "universal" : t === "lwf" ? "light" : t === "full" ? "heavy" : "receiver";
}

export const KIND_LABEL: Record<NodeKind, string> = {
  universal: "Universal forwarder",
  light: "Light forwarder",
  heavy: "Heavy forwarder",
  instance: "Splunk instance",
  indexer: "Indexer",
  cloud: "Splunk Cloud",
  receiver: "Receiver",
};

export function forwarding(catalog: Catalog): Forwarding {
  const nodes = new Map<string, FwdNode>();
  const ipName = new Map<string, string>();
  const keyOf = (name: string, group?: string): string => {
    const s = short(name);
    const ip = ipName.get(s);
    if (ip) return ip;
    const stack = cloudStack(s);
    // Full names are kept: two domains may share a short name.
    return stack !== undefined || CLOUD.test(s) || /^splunkcloud/i.test(group ?? "") ? `cloud:${stack ?? ""}` : s;
  };
  const node = (key: string, name: string, kind: NodeKind): FwdNode => {
    let n = nodes.get(key);
    if (!n) {
      if (key.startsWith("cloud:")) {
        const stack = key.slice(6);
        n = { key, name: stack ? `Splunk Cloud (${stack})` : "Splunk Cloud", kind: "cloud", entities: [], stack: stack || undefined };
      } else n = { key, name, kind, entities: [] };
      nodes.set(key, n);
    } else if (n.kind === "receiver" && kind !== "receiver") n.kind = kind;
    return n;
  };
  // Short names match full ones: "hf-a" and "hf-a.corp.example" are one machine.
  const alias = new Map<string, string>();
  const resolve = (name: string, group?: string) => {
    const k = keyOf(name, group);
    if (k.startsWith("cloud:")) return k;
    return alias.get(k) ?? alias.get(k.split(".")[0]) ?? k;
  };

  const forwarders = catalog.ofType("forwarder");
  for (const f of forwarders) {
    const k = short(f.name);
    alias.set(k, k);
    alias.set(k.split(".")[0], k);
    const ip = prop<string>(f, "sourceIp");
    if (ip) ipName.set(ip, k);
  }
  for (const inst of catalog.bundle.instances) {
    const name = prop<string>(inst, "serverName");
    if (name) { const k = short(name); if (!alias.has(k)) { alias.set(k, k); alias.set(k.split(".")[0], k); } }
  }

  const hops = new Map<string, Hop>();
  const hop = (from: string, to: string, seen: boolean, extra: Partial<Hop> = {}) => {
    if (from === to) return;
    const id = `${from}>${to}`;
    const h = hops.get(id) ?? { from, to, seen: false, configured: false };
    if (seen) h.seen = true; else h.configured = true;
    h.routedOnly = !h.seen && (h.routedOnly ?? true) && !!extra.routedOnly;
    if (extra.kb24h) h.kb24h = (h.kb24h ?? 0) + extra.kb24h;
    if (extra.ssl !== undefined && extra.ssl !== null) h.ssl = extra.ssl;
    if (extra.ack !== undefined && extra.ack !== null) h.ack = extra.ack;
    hops.set(id, h);
  };

  for (const f of forwarders) {
    const from = resolve(f.name);
    const n = node(from, f.name, kindOf(prop<string>(f, "fwdType")));
    n.entities.push(f);
    for (const r of prop<{ host: string; kb24h?: number; ssl?: boolean | null; ack?: boolean | null }[]>(f, "receivers") ?? []) {
      const to = resolve(r.host);
      node(to, r.host, "receiver");
      hop(from, to, true, r);
    }
    const received = (prop<unknown[]>(f, "receivers") ?? []).length > 0;
    for (const d of prop<{ ip?: string; group?: string; kb24h?: number }[]>(f, "destinations") ?? []) {
      if (!d.ip) continue;
      const to = resolve(d.ip, d.group);
      // The receivers already said where it sends: an address not named is one of them.
      if (received && to === short(d.ip)) continue;
      node(to, d.group && !to.startsWith("cloud:") && to === short(d.ip) ? `${d.ip} (${d.group})` : d.ip, "receiver");
      hop(from, to, true, { kb24h: d.kb24h });
    }
  }

  // Configured: an instance's own outputs.conf, and outputs deployment apps give their clients.
  const servers = (o: Entity) => (prop<string[]>(o, "servers") ?? []).map((s) => s.trim()).filter(Boolean);
  for (const o of catalog.ofType("outputGroup")) {
    const group = (prop<string>(o, "group") ?? o.name).replace(/^tcpout:/, "");
    const apps = catalog.edgesTo(o.id).filter((x) => x.type === "deploys").map((x) => catalog.byId.get(x.from)).filter((e): e is Entity => e?.type === "deploymentApp");
    const senders: string[] = [];
    if (apps.length) {
      for (const app of apps) {
        for (const x of catalog.edgesFrom(app.id)) {
          const c = x.type === "deploys" ? catalog.byId.get(x.to) : undefined;
          if (c?.type !== "deploymentClient") continue;
          const name = prop<string>(c, "hostname") ?? c.displayName ?? c.name;
          const k = resolve(name);
          const n = node(k, name, prop<string>(c, "deploymentServerInstance") ? "instance" : "universal");
          if (!n.entities.includes(c)) n.entities.push(c);
          senders.push(k);
        }
      }
    } else {
      const inst = catalog.bundle.instances.find((i) => i.id === o.instance);
      const name = (inst && prop<string>(inst, "serverName")) ?? inst?.name ?? o.instance;
      const k = resolve(name);
      node(k, name, inst?.kind === "splunkCloud" ? "cloud" : "instance");
      senders.push(k);
    }
    for (const s of servers(o)) {
      const to = resolve(s, group);
      node(to, s.replace(/:\d+$/, ""), "receiver");
      const routedOnly = !prop<boolean>(o, "default");
      for (const k of senders) hop(k, to, false, { ssl: prop<boolean>(o, "ssl") ?? null, ack: prop<boolean>(o, "useAck") ?? null, routedOnly });
    }
  }

  // Splunk Cloud named only by its output group is the one stack named elsewhere.
  const stacks = [...nodes.keys()].filter((k) => k.startsWith("cloud:") && k !== "cloud:");
  if (stacks.length === 1 && nodes.has("cloud:")) {
    for (const h of hops.values()) { if (h.to === "cloud:") h.to = stacks[0]; if (h.from === "cloud:") h.from = stacks[0]; }
    nodes.delete("cloud:");
  }
  const all = [...new Map([...hops.values()].map((h) => [`${h.from}>${h.to}`, h])).values()];
  const out = new Map<string, string[]>(), inn = new Map<string, string[]>();
  // Pushed, not copied: one indexer can receive from tens of thousands of forwarders.
  for (const h of all) {
    if (h.routedOnly) continue;
    (out.get(h.from) ?? out.set(h.from, []).get(h.from)!).push(h.to);
    (inn.get(h.to) ?? inn.set(h.to, []).get(h.to)!).push(h.from);
  }
  // A receiver that sends on is an intermediate; one that does not is where data is indexed.
  for (const n of nodes.values()) {
    if ((n.kind === "receiver" || n.kind === "instance") && inn.has(n.key) && !out.has(n.key)) n.kind = "indexer";
  }

  // Tiers: the longest way from a source; a loop is noted and cut.
  const tierOf = new Map<string, number>();
  const loops: string[] = [];
  const sources = [...nodes.values()].filter((n) => out.has(n.key) && !inn.has(n.key));
  // Depth first, with a stack of its own: a chain thousands of hops long must not overflow
  // the call stack.
  for (const s of sources) {
    const path = new Set<string>();
    const stack: { k: string; depth: number; i: number }[] = [];
    const enter = (k: string, depth: number) => {
      if (path.has(k)) { loops.push([...path, k].join(" → ")); return; }
      if ((tierOf.get(k) ?? -1) >= depth) return;
      tierOf.set(k, depth);
      path.add(k);
      stack.push({ k, depth, i: 0 });
    };
    enter(s.key, 0);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top.k) ?? [];
      if (top.i < next.length) enter(next[top.i++], top.depth + 1);
      else { stack.pop(); path.delete(top.k); }
    }
  }
  const intermediates = [...nodes.values()].filter((n) => inn.has(n.key) && out.has(n.key));
  const tiers = intermediates.reduce((m, n) => Math.max(m, tierOf.get(n.key) ?? 0), 0);

  // Routes: sources reaching the same layers, together.
  const routes = new Map<string, Route>();
  for (const s of sources) {
    const layers: string[][] = [];
    let at = new Set([s.key]);
    const seen = new Set<string>(at);
    for (let i = 0; i < 8 && at.size; i++) {
      const next = new Set<string>();
      for (const k of at) for (const t of out.get(k) ?? []) if (!seen.has(t)) { next.add(t); seen.add(t); }
      if (next.size) layers.push([...next].sort());
      at = next;
    }
    const id = layers.map((l) => l.join(",")).join(">");
    const r = routes.get(id) ?? { layers, sources: [] };
    r.sources.push(s);
    routes.set(id, r);
  }
  return {
    nodes, hops: all, intermediates, tiers, tierOf, loops,
    routes: [...routes.values()].sort((a, b) => b.sources.length - a.sources.length),
  };
}

/** "3 universal forwarders → hf-a, hf-b → Splunk Cloud (acme)". */
export function describeRoute(f: Forwarding, r: Route): string {
  const kinds = new Map<NodeKind, number>();
  for (const s of r.sources) kinds.set(s.kind, (kinds.get(s.kind) ?? 0) + 1);
  const who = [...kinds.entries()].map(([k, n]) => `${n.toLocaleString()} ${KIND_LABEL[k].toLowerCase()}${n === 1 ? "" : "s"}`).join(", ");
  const layer = (l: string[]) => {
    const names = l.map((k) => f.nodes.get(k)?.name ?? k);
    const idx = l.filter((k) => f.nodes.get(k)?.kind === "indexer");
    if (idx.length > 3) return [...l.filter((k) => f.nodes.get(k)?.kind !== "indexer").map((k) => f.nodes.get(k)?.name ?? k), `${idx.length} indexers`].join(", ");
    return names.join(", ");
  };
  return [who, ...r.layers.map(layer)].join(" → ");
}
