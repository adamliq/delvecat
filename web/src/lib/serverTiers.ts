/**
 * Where one server sits in the wider set-up, for its page: its tier among deployment servers
 * (a second-tier server takes apps from an upstream one), whether it both receives and
 * forwards Splunk data (with outputs.conf's indexAndForward), and its tier in the forwarding
 * chain (universal forwarders → intermediate forwarders → indexers). Built on the forwarding
 * graph of the Data flow page and the deployment tiers of the build: nothing new is collected.
 */
import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { forwarding, KIND_LABEL, type Forwarding, type FwdNode } from "./forwarding";
import type { ServerRow } from "./servers";
import { wholeCatalog } from "./stacks";
import { deploymentNeighbours, tierFacts } from "./tiers";

const ORDINAL = ["", "1st", "2nd", "3rd"];
export const ordinal = (n: number) => ORDINAL[n] ?? `${n}th`;

const short = (s: string) => s.trim().toLowerCase().replace(/:\d+$/, "");
const props = (e: { properties?: unknown }) => (e.properties ?? {}) as Record<string, unknown>;
const str = (v: unknown) => (typeof v === "string" && v.trim() ? v : undefined);

// ---- Deployment server tiers ----

export interface DeploymentTier {
  /** 1 = top (takes apps from no other deployment server). */
  tier?: number;
  /** Deployment servers in the chain: false for a deployment server on its own. */
  multiTier: boolean;
  upstream?: string;
  downstream: string[];
  /** A second-tier server whose repositoryLocation is not deployment-apps: what it takes
   * from upstream it installs for itself, and does not pass on. */
  relaysApps?: boolean;
}

/** The deployment-server tier of a server with that role, from the stacks built on it (their
 * deploymentclient.conf, joined across builds), else from the deployment servers that list it
 * as a client. Undefined for a server that is not a deployment server. */
export function deploymentTier(catalog: Catalog, row: ServerRow): DeploymentTier | undefined {
  if (!row.roles.includes("Deployment server")) return undefined;
  const whole = wholeCatalog(catalog.bundle);
  const name = (id: string) => whole.instances.find((i) => i.id === id)?.name ?? id;
  for (const inst of row.built) {
    const t = tierFacts(inst);
    const n = deploymentNeighbours(whole, inst.id);
    if (!t && !n.upstream && !n.downstream.length) continue;
    const tier = t?.tier ?? (n.upstream ? undefined : 1);
    return {
      tier, multiTier: !!n.upstream || n.downstream.length > 0,
      upstream: n.upstream?.name, downstream: n.downstream.map((d) => d.name), relaysApps: t?.relaysApps,
    };
  }
  // Not built here, or built with nothing above or below: another deployment server listing it
  // as a client puts it below that one.
  const above = row.managedBy.find((id) => {
    const i = whole.instances.find((x) => x.id === id);
    return i && (i.kind === "deploymentServer" || ((i as { roles?: string[] }).roles ?? []).includes("deployment_server"));
  });
  if (above) {
    const t = tierFacts(whole.instances.find((i) => i.id === above));
    return { tier: (t?.tier ?? 1) + 1, multiTier: true, upstream: name(above), downstream: [] };
  }
  return row.built.length ? { tier: 1, multiTier: false, downstream: [] } : undefined;
}

/** "2nd tier of a multi-tier deployment: takes apps from ds-top; passes them on to ds-eu". */
export function deploymentTierText(t: DeploymentTier): string {
  if (!t.multiTier) return "Single tier: no deployment server above or below it";
  const parts = [
    t.upstream && `takes apps from ${t.upstream}${t.relaysApps === false ? " (for itself only: its repositoryLocation is not deployment-apps, so it does not pass them on)" : ""}`,
    t.downstream.length > 0 && `passes apps on to ${t.downstream.join(", ")}`,
  ].filter(Boolean);
  const which = t.tier ? `${ordinal(t.tier)} tier` : "Below the top tier";
  return `${which} of a multi-tier deployment${parts.length ? `: ${parts.join("; ")}` : ""}`;
}

// ---- Forwarding tiers ----

const FORWARDING = new WeakMap<Catalog, Forwarding>();
function forwardingOf(catalog: Catalog): Forwarding {
  let f = FORWARDING.get(catalog);
  if (!f) FORWARDING.set(catalog, (f = forwarding(catalog)));
  return f;
}

export interface ForwardingPlace {
  node: FwdNode;
  /** 1 = where data starts (forwarders that receive from no other). */
  tier: number;
  /** Tiers on the longest chain through it, from where data starts to where it is indexed. */
  of: number;
  /** What sends to it and where it sends (default groups and what was seen; routed-only left out). */
  from: FwdNode[];
  to: FwdNode[];
}

/** The server's node in the forwarding graph: by its objects, else by any name it goes by. */
function nodeOf(f: Forwarding, row: ServerRow): FwdNode | undefined {
  const mine = new Set<Entity>(row.objects);
  for (const n of f.nodes.values()) if (n.entities.some((e) => mine.has(e))) return n;
  const names = new Set<string>([row.name, ...row.built.map((i) => str(props(i).serverName) ?? ""), ...row.objects.map((e) => str(props(e).hostname) ?? e.name)]
    .filter(Boolean).map(short));
  const shortNames = new Set([...names].map((n) => n.split(".")[0]));
  for (const n of f.nodes.values()) if (names.has(n.key)) return n;
  for (const n of f.nodes.values()) if (!n.key.startsWith("cloud:") && shortNames.has(n.key.split(".")[0])) return n;
  return undefined;
}

/** Where the server sits in the forwarding chain, or undefined when no hop names it. */
export function forwardingPlace(catalog: Catalog, row: ServerRow): ForwardingPlace | undefined {
  const f = forwardingOf(catalog);
  const node = nodeOf(f, row);
  if (!node) return undefined;
  const live = f.hops.filter((h) => !h.routedOnly);
  const from = live.filter((h) => h.to === node.key).map((h) => f.nodes.get(h.from)).filter((n): n is FwdNode => !!n);
  const to = live.filter((h) => h.from === node.key).map((h) => f.nodes.get(h.to)).filter((n): n is FwdNode => !!n);
  if (!from.length && !to.length) return undefined;
  const tier = (f.tierOf.get(node.key) ?? 0) + 1;
  return { node, tier, of: tier + depthBelow(f).get(node.key)!, from, to };
}

/** For each node, the hops on the longest way on to where data stops, worked out once per
 * graph: each node once (memoised), so many parallel routes cost no more than one; a loop
 * is cut where it closes. */
const DEPTHS = new WeakMap<Forwarding, Map<string, number>>();
function depthBelow(f: Forwarding): Map<string, number> {
  let depth = DEPTHS.get(f);
  if (depth) return depth;
  const out = new Map<string, string[]>();
  for (const h of f.hops) if (!h.routedOnly) (out.get(h.from) ?? out.set(h.from, []).get(h.from)!).push(h.to);
  depth = new Map();
  const onPath = new Set<string>();
  // Iterative depth-first walk: a chain thousands of hops long must not overflow the stack.
  for (const start of f.nodes.keys()) {
    if (depth.has(start)) continue;
    const stack: { k: string; i: number; best: number }[] = [{ k: start, i: 0, best: 0 }];
    onPath.add(start);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top.k) ?? [];
      if (top.i < next.length) {
        const t = next[top.i++];
        if (onPath.has(t)) continue;
        const known = depth.get(t);
        if (known !== undefined) { top.best = Math.max(top.best, 1 + known); continue; }
        onPath.add(t);
        stack.push({ k: t, i: 0, best: 0 });
      } else {
        stack.pop();
        onPath.delete(top.k);
        depth.set(top.k, top.best);
        const parent = stack[stack.length - 1];
        if (parent) parent.best = Math.max(parent.best, 1 + top.best);
      }
    }
  }
  DEPTHS.set(f, depth);
  return depth;
}

const names = (ns: FwdNode[], max = 3) => {
  const list = [...new Set(ns.map((n) => n.name))];
  return list.length > max ? `${list.slice(0, max).join(", ")} and ${list.length - max} more` : list.join(", ");
};

/** "2nd of 3 tiers (intermediate forwarder): receives from 12 forwarders; sends to idx1, idx2". */
export function forwardingTierText(p: ForwardingPlace): string {
  const where = p.of === 1 ? "" : p.tier === 1 ? "where data starts" : p.tier === p.of ? (p.node.kind === "cloud" ? "Splunk Cloud, where data is indexed" : "where data is indexed") : "intermediate forwarder";
  const head = p.of <= 1 ? "One tier" : `${ordinal(p.tier)} of ${p.of} tiers${where ? ` (${where})` : ""}`;
  const parts = [
    p.from.length > 0 && `receives from ${p.from.length > 3 ? `${p.from.length.toLocaleString()} ${senderKind(p.from)}` : names(p.from)}`,
    p.to.length > 0 && `sends to ${names(p.to)}`,
  ].filter(Boolean);
  return `${head}${parts.length ? `: ${parts.join("; ")}` : ""}`;
}

function senderKind(ns: FwdNode[]): string {
  const kinds = new Set(ns.map((n) => n.kind));
  return kinds.size === 1 ? `${KIND_LABEL[[...kinds][0]].toLowerCase()}s` : "forwarders";
}

// ---- Receives and forwards ----

export interface ReceiveForward {
  receives: boolean;
  forwards: boolean;
  /** outputs.conf: indexAndForward (or [indexAndForward] index), when read. */
  indexAndForward?: boolean;
  /** The setting that says so: "indexAndForward = false" or "[indexAndForward] index = true". */
  setting?: string;
}

/** Whether it receives Splunk data (forwarders seen sending to it, or a splunktcp input) and
 * forwards it (hops from it, or a default tcpout group), with indexAndForward. */
export function receiveForward(catalog: Catalog, row: ServerRow, place: ForwardingPlace | undefined): ReceiveForward {
  const built = new Set(row.built.map((i) => i.id));
  const splunktcp = catalog.ofType("input").some((e) => e.instance && built.has(e.instance) && !str(props(e).deploymentApp)
    && /^splunktcp/.test(str(props(e).kind) ?? "") && props(e).disabled !== true);
  const server = row.objects.find((e) => e.type === "splunkServer" && typeof props(e).indexesLocally === "boolean");
  const p = server ? props(server) : {};
  const groups = Array.isArray(p.tcpoutDefaultGroups) && p.tcpoutDefaultGroups.length > 0;
  const ownOutputs = catalog.ofType("outputGroup").some((e) => e.instance && built.has(e.instance) && !str(props(e).deploymentApp) && props(e).default === true);
  const iaf = typeof p.indexesLocally === "boolean" ? p.indexesLocally : undefined;
  const setting = typeof p.localIndexing === "boolean" ? `[indexAndForward] index = ${p.localIndexing}`
    : typeof p.indexAndForward === "boolean" ? `indexAndForward = ${p.indexAndForward}` : undefined;
  return {
    receives: (place?.from.length ?? 0) > 0 || splunktcp,
    forwards: (place?.to.length ?? 0) > 0 || groups || ownOutputs,
    indexAndForward: iaf, setting,
  };
}

/** "Yes: receives and forwards; indexAndForward = false (does not keep a copy)". */
export function receiveForwardText(r: ReceiveForward): string | undefined {
  if (!r.receives && !r.forwards) return undefined;
  const copy = r.indexAndForward === undefined
    ? "indexAndForward not read (outputs.conf of this server is not in the catalog)"
    : `indexAndForward ${r.indexAndForward ? "true" : "false"}${r.setting?.startsWith("[") ? ` (${r.setting})` : ""}: ${r.indexAndForward ? "keeps a copy and indexes it here" : "sends on without indexing here"}`;
  if (r.receives && r.forwards) return `Yes: receives and forwards Splunk data; ${copy}`;
  if (r.forwards) return `No: forwards, receives none; ${copy}`;
  return "No: receives Splunk data and forwards none";
}
