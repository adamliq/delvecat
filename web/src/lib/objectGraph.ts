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
import { typeGroup } from "./labels";
import { deploymentLinks, isServer, SERVER, server, serverInstances } from "./deploymentGraph";
import { searchPath } from "./routes";

/** Areas, in the order they are laid out; colours are the categorical slots in fixed order. */
const STAGES: StageDef[] = [
  { id: "access", label: "Platform and access", x: 0.06, shape: "diamond", color: "var(--viz-slot-7, #6250d6)" },
  { id: "inputs", label: "Inputs and forwarding", x: 0.2, shape: "square", color: "var(--viz-slot-3, #1baf7a)" },
  { id: "data", label: "Data", x: 0.36, shape: "circle", color: "var(--viz-slot-1, #2a78d6)" },
  { id: "knowledge", label: "Knowledge objects", x: 0.5, shape: "hexagon", color: "var(--viz-slot-4, #eda100)" },
  { id: "use", label: "Searches and dashboards", x: 0.64, shape: "triangle", color: "var(--viz-slot-2, #eb6834)" },
  { id: "security", label: "Security", x: 0.8, shape: "diamond", color: "var(--viz-slot-5, #e87ba4)" },
  { id: "other", label: "Other", x: 0.94, shape: "square", color: "var(--viz-neutral, #9aa1ab)" },
];

const AREA_STAGE: Record<string, string> = {
  "Platform and access": "access",
  "Inputs and forwarding": "inputs",
  Data: "data",
  "Knowledge objects": "knowledge",
  "Searches, alerts and dashboards": "use",
  "Enterprise Security": "security",
  SOAR: "security",
  "UEBA and Exposure Analytics": "security",
};

export const objectStage = (e: Entity): string => (isServer(e) ? "inputs" : AREA_STAGE[typeGroup(e.type)] ?? "other");

const DEPLOYMENT = new Set(["serverClass", "deploymentApp", "deploymentClient"]);

/** Kinds whose data goes against the relationship (the search reads the index). */
const REVERSED = new Set(["reads", "uses", "reads field"]);

/** A link's kind, as words. */
const KIND: Record<string, string> = {
  mapsTo: "maps to", grantsAccess: "grants access to", memberOf: "member of", owns: "owns", readsField: "reads field", definesField: "defines field", sameMachine: "same machine",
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
const degree = (catalog: Catalog, e: Entity) => (isServer(e) ? deploymentLinks(catalog, e.id).length : neighbours(catalog, e.id).length);

const prop = (e: Entity, k: string) => (e.properties as Record<string, unknown> | undefined)?.[k];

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
        let best: Entity | undefined, most = -1;
        for (const e of c.ofType(type)) {
          if (e.name.startsWith("_")) continue;
          const w = weightOf(e);
          if (w > most) { best = e; most = w; }
        }
        if (best && most > 0) return best;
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
    typeMarks: true,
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
