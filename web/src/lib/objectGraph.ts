/**
 * Every object and every relationship of the catalog as a graph to explore one hop at a time,
 * like the data flow and deployment graphs but not limited to one subject: start anywhere
 * (an app, a role, a lookup, a correlation search) and bloom out over whatever links it has.
 *
 * Objects are placed left to right by area: platform and access, inputs and forwarding, data,
 * knowledge objects, searches and dashboards, security, and the rest.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { GraphLink, GraphModel, Neighbour, StageDef } from "./graphModel";
import { AREAS, areaOfType } from "./marks";
import { deploymentLinks, isServer, SERVER, server, serverInstances } from "./deploymentGraph";
import { searchPath } from "./routes";
import { prop } from "./labels";

/** Areas, in the order they are laid out (lib/marks.ts: each with its shape and colour). */
const XS: Record<string, number> = { access: 0.06, inputs: 0.2, data: 0.36, knowledge: 0.5, use: 0.64, security: 0.8, other: 0.94 };
const STAGES: StageDef[] = AREAS.map((a) => ({ id: a.id, label: a.label, x: XS[a.id], shape: a.shape, color: a.css }));

export const objectStage = (e: Entity): string => (isServer(e) ? "inputs" : areaOfType(e.type));

const DEPLOYMENT = new Set(["serverClass", "deploymentApp", "deploymentClient"]);

/** Kinds whose data goes against the relationship (the search reads the index). */
const REVERSED = new Set(["reads", "uses", "reads field", "drills into"]);

/** A link's kind, as words. */
const KIND: Record<string, string> = {
  mapsTo: "maps to", grantsAccess: "grants access to", memberOf: "member of", owns: "owns", readsField: "reads field", definesField: "defines field", sameMachine: "same machine", drillsInto: "drills into",
};

/** Every object linked to this one, either way, by any relationship. */
function neighbours(catalog: Catalog, id: string): Neighbour[] {
  const out: Neighbour[] = [];
  const seen = new Map<string, GraphLink>();
  const add = (e: Entity | undefined, source: string, target: string, kind: string, inferred?: boolean) => {
    if (!e || e.id === id) return;
    const key = `${source}>${target}`;
    const words = KIND[kind] ?? kind;
    const had = seen.get(key);
    // Another kind of relationship between the same two objects: one link, both kinds.
    if (had) { if (!(had.kinds ??= [had.kind]).includes(words)) had.kinds.push(words); return; }
    const link = { source, target, kind: words, ...(inferred ? { inferred } : {}) } as GraphLink;
    seen.set(key, link);
    out.push({ entity: e, link });
  };
  // A deployment server is not an object of the catalog: its links come from the deployment
  // graph (its classes, apps it holds, the servers it passes apps to).
  if (id.startsWith(`${SERVER}:`)) {
    for (const n of deploymentLinks(catalog, id)) add(n.entity, n.link.source, n.link.target, n.link.kind);
    return out;
  }
  // The roles of one machine are linked by name (sameMachine), also where the build links
  // them otherwise (a forwarder feeds its host): that other link is drawn.
  const from = catalog.edgesFrom(id), to = catalog.edgesTo(id);
  const joined = new Set<string>();
  for (const x of from) if (x.type !== "sameMachine") joined.add(x.to);
  for (const x of to) if (x.type !== "sameMachine") joined.add(x.from);
  for (const x of from) if (x.type !== "sameMachine" || !joined.has(x.to)) add(catalog.byId.get(x.to), id, x.to, x.type, x.origin === "inferred");
  for (const x of to) if (x.type !== "sameMachine" || !joined.has(x.from)) add(catalog.byId.get(x.from), x.from, id, x.type, x.origin === "inferred");
  // A server class, app or client links to the deployment server it is on.
  const self = catalog.byId.get(id);
  if (self && DEPLOYMENT.has(self.type)) {
    for (const n of deploymentLinks(catalog, id)) if (isServer(n.entity)) add(n.entity, n.link.source, n.link.target, n.link.kind);
  }
  return out;
}

/** How connected an object is: the objects it links to, either way (as its neighbours list
 * them: two links to one object count once). */
const degree = (catalog: Catalog, e: Entity) =>
  isServer(e) ? deploymentLinks(catalog, e.id).length : DEPLOYMENT.has(e.type) ? neighbours(catalog, e.id).length : linkedCount(catalog, e.id);

/** neighbours(catalog, id).length for an object that is not part of a deployment, counted
 * without making a link for each (an index can have tens of thousands, and the first
 * object shown is the most connected of every index). */
function linkedCount(catalog: Catalog, id: string): number {
  const from = catalog.edgesFrom(id), to = catalog.edgesTo(id);
  let same = false;
  for (const x of from) if (x.type === "sameMachine") { same = true; break; }
  if (!same) for (const x of to) if (x.type === "sameMachine") { same = true; break; }
  const joined = new Set<string>();
  if (same) {
    for (const x of from) if (x.type !== "sameMachine") joined.add(x.to);
    for (const x of to) if (x.type !== "sameMachine") joined.add(x.from);
  }
  const out = new Set<string>(), into = new Set<string>();
  for (const x of from) if (x.to !== id && (x.type !== "sameMachine" || !joined.has(x.to)) && catalog.byId.has(x.to)) out.add(x.to);
  for (const x of to) if (x.from !== id && (x.type !== "sameMachine" || !joined.has(x.from)) && catalog.byId.has(x.from)) into.add(x.from);
  return out.size + into.size;
}


/** No fewer than degree(): the relationships of an object outside a deployment, each
 * linking at most one other object; unbounded for deployment objects. */
const maxDegree = (catalog: Catalog, e: Entity) =>
  isServer(e) || DEPLOYMENT.has(e.type) ? Infinity : catalog.edgesFrom(e.id).length + catalog.edgesTo(e.id).length;

/** A name the build could not tell apart: several machines of the stack have it. */
function ambiguity(e: Entity): string | undefined {
  const many = prop(e, "machineGroupTooLarge");
  if (typeof many === "number") return `Not linked as the same machine: ${many.toLocaleString()} objects in this catalog have this name, more than one machine's roles.`;
  const n = prop(e, "ambiguousMachineName");
  if (typeof n !== "number") return undefined;
  const h = prop(e, "hostname");
  return `Not linked as the same machine: ${n.toLocaleString()} machines in this catalog are called ${typeof h === "string" && h ? h : e.name} in different domains, and this name could be any of them.`;
}

/** The object graph of a catalog: sizes count links against it. */
export function objectModel(catalog: Catalog): GraphModel {
  const weights = new Map<string, number>();
  const weightOf = (e: Entity) => {
    let w = weights.get(e.id);
    if (w === undefined) weights.set(e.id, (w = degree(catalog, e)));
    return w;
  };
  return {
    name: "Object",
    stages: STAGES,
    // Every object drawn by how connected it is.
    sizedStage: "*",
    stageOf: objectStage,
    neighbours,
    // A good first object: the most connected index (where data and use meet), else the most
    // connected object of a few common kinds.
    startObject: (c) => {
      for (const type of ["index", "app", "role", "savedSearch"] as const) {
        // The first of the most connected. An object's relationships bound how many objects it
        // links to, so those taken most-related first stop once none left can do better.
        const pool = c.ofType(type).map((e, at) => ({ e, at, bound: maxDegree(c, e) })).filter((x) => !x.e.name.startsWith("_"))
          .sort((a, b) => b.bound - a.bound || a.at - b.at);
        let best: (typeof pool)[number] | undefined, most = -1;
        for (const x of pool) {
          if (x.bound < most || (x.bound === most && best && x.at > best.at)) {
            if (x.bound < most) break;
            continue;
          }
          const w = weightOf(x.e);
          if (w > most || (w === most && best && x.at < best.at)) { best = x; most = w; }
        }
        if (best && most > 0) return best.e;
      }
      // A deployment-only catalog: the deployment server with the most links.
      const ds = serverInstances(c).map((i) => server(c, i)!).filter(Boolean).sort((a, b) => weightOf(b) - weightOf(a))[0];
      return ds ?? c.entities[0];
    },
    startable: (c, q) => {
      const t = q.trim().toLowerCase();
      if (t.length < 2) return [];
      const found: Entity[] = [];
      for (const i of serverInstances(c)) { const s = server(c, i); if (s && s.name.toLowerCase().includes(t)) found.push(s); }
      for (const e of c.entities) {
        if ((e.displayName ?? e.name).toLowerCase().includes(t)) found.push(e);
        if (found.length >= 200) break;
      }
      // Exact names first, then the shortest, then the most connected.
      return found
        .sort((a, b) => Number((b.displayName ?? b.name).toLowerCase() === t) - Number((a.displayName ?? a.name).toLowerCase() === t)
          || (a.displayName ?? a.name).length - (b.displayName ?? b.name).length || weightOf(b) - weightOf(a))
        .slice(0, 10);
    },
    resolve: (c, id) => (id.startsWith(`${SERVER}:`) ? server(c, id.slice(SERVER.length + 1)) : undefined),
    pageOf: (e) => (isServer(e) ? searchPath({ instance: e.instance }) : undefined),
    typeName: (e) => (isServer(e) ? "Deployment server" : undefined),
    weightOf,
    weightText: (e) => {
      const n = weightOf(e);
      return n ? `${n.toLocaleString()} linked object${n === 1 ? "" : "s"}` : undefined;
    },
    searchHint: "Start from any object: an app, role, index, lookup, search…",
    // Data relationships point the way the data goes, as the lineage tab draws them: an
    // index → the search that reads it, a lookup → the search that uses it. The others
    // point from the object that holds or grants (an app contains, a role grants access).
    reversed: (kind) => REVERSED.has(kind),
    flowToggle: true,
    height: 760,
    captionOf: (e) => (e.type === "adhocSearch" ? e.name.replace(/\s+/g, " ").trim() : undefined),
    arrowText: "data links (reads, uses, writes, feeds) point the way the data goes; the others from the object that holds or grants",
    sizeText: "how many objects it links to (log scale, full size at 200)",
    sizeRef: 200,
    sameMachine: (c, id) => [
      ...c.edgesFrom(id).filter((x) => x.type === "sameMachine").map((x) => x.to),
      ...c.edgesTo(id).filter((x) => x.type === "sameMachine").map((x) => x.from),
    ],
    badgeOf: (e) => { const t = ambiguity(e); return t ? { text: "?", title: t } : undefined; },
    noteOf: (c, e) => {
      const servers = prop(e, "splunkServerOf");
      const names = Array.isArray(servers) ? servers.map((id) => c.bundle.instances.find((i) => i.id === id)?.name ?? String(id)) : [];
      return [ambiguity(e), names.length ? `The Splunk server ${names.join(" and ")} (its own name).` : undefined].filter(Boolean).join(" ") || undefined;
    },
  };
}
