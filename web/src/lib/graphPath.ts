/**
 * How two objects are connected: the shortest chain of links between them, either way
 * along each link (an app contains a search that reads an index), over a graph model's
 * neighbours. Searched from both ends at once, a hop at a time, so a short path is found
 * without walking the whole catalog; it stops at a number of links and at a budget of
 * objects looked at.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import type { GraphLink, GraphModel } from "./graphModel";

export type PathResult =
  | { found: true; objects: Entity[]; links: GraphLink[] }
  | { found: false; reason: "none" | "limit"; maxLinks: number };

export function shortestPath(model: GraphModel, catalog: Catalog, from: string, to: string, maxLinks = 6, budget = 300_000): PathResult {
  const get = (id: string) => model.resolve?.(catalog, id) ?? catalog.byId.get(id);
  const a = get(from), b = get(to);
  if (!a || !b) return { found: false, reason: "none", maxLinks };
  if (from === to) return { found: true, objects: [a], links: [] };
  // Each side: how every object reached was reached (the object before it and the link).
  const prevA = new Map<string, { id: string; link: GraphLink; e: Entity } | null>([[from, null]]);
  const prevB = new Map<string, { id: string; link: GraphLink; e: Entity } | null>([[to, null]]);
  const objs = new Map<string, Entity>([[from, a], [to, b]]);
  let frontA = [from], frontB = [to], depth = 0, looked = 0;
  while (frontA.length && frontB.length && depth < maxLinks) {
    // Grow the smaller side.
    const fromA = frontA.length <= frontB.length;
    const front = fromA ? frontA : frontB, mine = fromA ? prevA : prevB, other = fromA ? prevB : prevA;
    const next: string[] = [];
    for (const id of front) {
      for (const n of model.neighbours(catalog, id)) {
        if (++looked > budget) return { found: false, reason: "limit", maxLinks };
        const nid = n.entity.id;
        if (mine.has(nid)) continue;
        mine.set(nid, { id, link: n.link, e: n.entity });
        objs.set(nid, n.entity);
        if (other.has(nid)) return join(nid, prevA, prevB, objs);
        next.push(nid);
      }
    }
    if (fromA) frontA = next; else frontB = next;
    depth++;
  }
  return { found: false, reason: "none", maxLinks };
}

function join(meet: string, prevA: Map<string, { id: string; link: GraphLink } | null>, prevB: Map<string, { id: string; link: GraphLink } | null>, objs: Map<string, Entity>): PathResult {
  const ids: string[] = [], links: GraphLink[] = [];
  for (let id: string | undefined = meet; id !== undefined;) {
    ids.unshift(id);
    const p = prevA.get(id);
    if (p) links.unshift(p.link);
    id = p?.id;
  }
  for (let p = prevB.get(meet); p;) {
    ids.push(p.id);
    links.push(p.link);
    p = prevB.get(p.id);
  }
  return { found: true, objects: ids.map((id) => objs.get(id)!), links };
}
