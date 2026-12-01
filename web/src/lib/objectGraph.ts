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
import type { GraphModel, Neighbour, StageDef } from "./graphModel";
import { typeGroup } from "./labels";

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
  "UEBA and Asset & Risk Intelligence": "security",
};

export const objectStage = (e: Entity): string => AREA_STAGE[typeGroup(e.type)] ?? "other";

/** A link's kind, as words. */
const KIND: Record<string, string> = {
  mapsTo: "maps to", grantsAccess: "grants access to", memberOf: "member of", readsField: "reads field", definesField: "defines field",
};

/** Every object linked to this one, either way, by any relationship. */
function neighbours(catalog: Catalog, id: string): Neighbour[] {
  const out: Neighbour[] = [];
  const seen = new Set<string>();
  const add = (e: Entity | undefined, source: string, target: string, kind: string) => {
    if (!e || e.id === id) return;
    const key = `${source}>${target}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ entity: e, link: { source, target, kind: KIND[kind] ?? kind } });
  };
  for (const x of catalog.edgesFrom(id)) add(catalog.byId.get(x.to), id, x.to, x.type);
  for (const x of catalog.edgesTo(id)) add(catalog.byId.get(x.from), x.from, id, x.type);
  return out;
}

/** How connected an object is: its links, both ways. */
const degree = (catalog: Catalog, e: Entity) => catalog.edgesFrom(e.id).length + catalog.edgesTo(e.id).length;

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
      return c.entities[0];
    },
    startable: (c, q) => {
      const t = q.trim().toLowerCase();
      if (t.length < 2) return [];
      const found: Entity[] = [];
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
    weightOf,
    weightText: (e) => {
      const n = weightOf(e);
      return n ? `${n.toLocaleString()} link${n === 1 ? "" : "s"}` : undefined;
    },
    searchHint: "Start from any object: an app, role, index, lookup, search…",
  };
}
