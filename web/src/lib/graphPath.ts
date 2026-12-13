/**
 * How two objects are connected: the shortest chains of links between them, either way
 * along each link (an app contains a search that reads an index), over a graph model's
 * neighbours. Searched from both ends at once, a hop at a time, so a short path is found
 * without walking the whole catalog; it stops at a number of links and at a budget of
 * objects looked at. Every chain of the shortest length is kept (up to a few), as Apache
 * HugeGraph's "all shortest paths" does; and, like its max_degree, busy objects (an index
 * every search reads, an app holding thousands of objects) are not gone through unless asked:
 * a path through them says little.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { GraphLink, GraphModel } from "./graphModel";

export type PathResult =
  | { found: true; objects: Entity[]; links: GraphLink[] }
  | { found: false; reason: "none" | "limit"; maxLinks: number };

export interface Route { objects: Entity[]; links: GraphLink[] }

export type PathsResult =
  | { found: true; routes: Route[]; more: boolean; busy: Entity[] }
  | { found: false; reason: "none" | "limit"; maxLinks: number; busy: Entity[] };

export interface PathOptions {
  maxLinks?: number;
  /** Neighbours looked at before giving up. */
  budget?: number;
  maxRoutes?: number;
  /** Objects with more links than this are not gone through (the two ends always are). */
  maxDegree?: number;
}

type Prev = { id: string; link: GraphLink };

export function shortestPaths(model: GraphModel, catalog: Catalog, from: string, to: string, opts: PathOptions = {}): PathsResult {
  const { maxLinks = 6, budget = 300_000, maxRoutes = 5, maxDegree = Infinity } = opts;
  const get = (id: string) => model.resolve?.(catalog, id) ?? catalog.byId.get(id);
  const a = get(from), b = get(to);
  if (!a || !b) return { found: false, reason: "none", maxLinks, busy: [] };
  if (from === to) return { found: true, routes: [{ objects: [a], links: [] }], more: false, busy: [] };
  // Each side: how far each object reached is, and every object (and link) it was reached
  // from at that distance.
  const depA = new Map<string, number>([[from, 0]]), depB = new Map<string, number>([[to, 0]]);
  const prevA = new Map<string, Prev[]>(), prevB = new Map<string, Prev[]>();
  const objs = new Map<string, Entity>([[from, a], [to, b]]);
  const busy = new Map<string, Entity>();
  const passable = (id: string) => id === from || id === to || catalog.edgeCount(id) <= maxDegree;
  let frontA = [from], frontB = [to], dA = 0, dB = 0, looked = 0;
  while (frontA.length && frontB.length && dA + dB < maxLinks) {
    // Grow the smaller side.
    const fromA = frontA.length <= frontB.length;
    const front = fromA ? frontA : frontB, dep = fromA ? depA : depB, prev = fromA ? prevA : prevB, other = fromA ? depB : depA;
    const d = (fromA ? dA : dB) + 1;
    const next: string[] = [];
    const meets: string[] = [];
    for (const id of front) {
      for (const n of model.neighbours(catalog, id)) {
        if (++looked > budget) return { found: false, reason: "limit", maxLinks, busy: [...busy.values()] };
        const nid = n.entity.id;
        // A busy object is not gone through, nor met in: a path through it says little.
        if (!passable(nid)) { busy.set(nid, n.entity); continue; }
        const was = dep.get(nid);
        if (was === undefined) {
          dep.set(nid, d);
          prev.set(nid, [{ id, link: n.link }]);
          objs.set(nid, n.entity);
          next.push(nid);
          if (other.has(nid)) meets.push(nid);
        } else if (was === d && !prev.get(nid)!.some((p) => p.id === id)) {
          prev.get(nid)!.push({ id, link: n.link });
        }
      }
    }
    if (fromA) { frontA = next; dA = d; } else { frontB = next; dB = d; }
    if (meets.length) {
      const total = (m: string) => depA.get(m)! + depB.get(m)!;
      let best = Infinity;
      for (const m of meets) best = Math.min(best, total(m)); // not Math.min(...): meets can be 100,000s
      const routes: Route[] = [];
      for (const m of meets.filter((x) => total(x) === best).sort()) {
        const rights = chains(m, prevB, maxRoutes + 1);
        for (const left of chains(m, prevA, maxRoutes + 1)) {
          const leftIds = [...left.ids].reverse(), leftLinks = [...left.links].reverse();
          for (const right of rights) {
            const ids = [...leftIds, ...right.ids.slice(1)];
            const links = [...leftLinks, ...right.links];
            routes.push({ objects: ids.map((x) => objs.get(x)!), links });
            if (routes.length > maxRoutes) break;
          }
          if (routes.length > maxRoutes) break;
        }
        if (routes.length > maxRoutes) break;
      }
      return { found: true, routes: routes.slice(0, maxRoutes), more: routes.length > maxRoutes, busy: [...busy.values()] };
    }
  }
  return { found: false, reason: "none", maxLinks, busy: [...busy.values()] };
}

/** Every chain back from ``m`` to its side's start (``m`` first), up to ``max``. */
function chains(m: string, prev: Map<string, Prev[]>, max: number): { ids: string[]; links: GraphLink[] }[] {
  const out: { ids: string[]; links: GraphLink[] }[] = [];
  const walk = (id: string, ids: string[], links: GraphLink[]) => {
    if (out.length >= max) return;
    const ps = prev.get(id);
    if (!ps) { out.push({ ids: [...ids], links: [...links] }); return; }
    for (const p of ps) walk(p.id, [...ids, p.id], [...links, p.link]);
  };
  walk(m, [m], []);
  return out;
}

/** The first shortest path. */
export function shortestPath(model: GraphModel, catalog: Catalog, from: string, to: string, maxLinks = 6, budget = 300_000): PathResult {
  const r = shortestPaths(model, catalog, from, to, { maxLinks, budget, maxRoutes: 1 });
  return r.found ? { found: true, ...r.routes[0] } : { found: false, reason: r.reason, maxLinks: r.maxLinks };
}
