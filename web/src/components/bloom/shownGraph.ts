/** What the bloom graph draws of the objects it holds: the filters applied, a machine's roles
 * drawn as one, and large groups of one type in one area drawn as clusters. Worked out on
 * every draw; kept apart from the component so each step can be read and tested alone. */
import type { SimulationLinkDatum } from "d3-force";
import type { Entity } from "../../generated/catalog";
import { pluralTypeLabel } from "../../lib/labels";
import { clusterOf } from "./clusters";
import { filterView } from "./filterView";
import { clearOf, groupAt, groupRadius } from "./limits";
import { radius, type Node } from "./parts";

export interface Edge extends SimulationLinkDatum<Node> { key: string; kind: string; kinds: string[]; inferred?: boolean }

export interface Shown {
  list: Node[];
  links: Edge[];
  /** Objects a filter hides that are drawn greyed, as they join shown ones to the start. */
  context: Set<string>;
  /** Objects that pass the filters but cannot be reached from the start. */
  unreachable: number;
  /** A machine's roles: each role's object to the one drawn for them, and its members. */
  repOf: Map<string, string>;
  membersOf: Map<string, Node[]>;
  /** Each clustered object to its cluster's id. */
  clusterIdOf: Map<string, string>;
}

/** Filters keep relationships whole: an object that passes is shown when it can still be
 * reached from where the graph started (over link types not hidden); an object a filter
 * hides but that joins a shown object to the start stays, greyed, so nothing floats
 * unconnected. Paths through objects that pass are preferred. */
export function filtered(all: Node[], links: Edge[], o: { roots: Iterable<string>; passes: (n: Node) => boolean; hiddenKinds: Set<string> }) {
  const context = new Set<string>();
  const view = filterView({
    links: links.map((e) => ({ a: (e.source as Node).id, b: (e.target as Node).id, kinds: e.kinds })),
    roots: o.roots, ids: new Set(all.map((n) => n.id)), passing: new Set(all.filter(o.passes).map((n) => n.id)), hiddenKinds: o.hiddenKinds,
  });
  for (const id of view.context) context.add(id);
  const list = all.filter((n) => view.keep.has(n.id) || view.context.has(n.id));
  const drawnIds = new Set(list.map((n) => n.id));
  const kept = links.filter((e) => !e.kinds.every((k) => o.hiddenKinds.has(k)) && drawnIds.has((e.source as Node).id) && drawnIds.has((e.target as Node).id));
  return { list, links: kept, context, unreachable: view.unreachable };
}

/** A machine's roles drawn as one (where the graph started, else its host): their links go
 * to it, and its panel lists them. ``sameMachine``: the other objects of an object's machine. */
export function groupedByMachine(list: Node[], links: Edge[], o: { sameMachine: (id: string) => string[]; nodes: Map<string, Node>; startId?: string }) {
  const repOf = new Map<string, string>();
  const membersOf = new Map<string, Node[]>();
  const ids = new Set(list.map((n) => n.id));
  for (const n of list) {
    if (!n.entity || repOf.has(n.id)) continue;
    const others = o.sameMachine(n.id).filter((id) => ids.has(id) && !repOf.has(id));
    if (!others.length) continue;
    const group = [n, ...others.map((id) => o.nodes.get(id)!)];
    const rep = group.find((m) => m.id === o.startId) ?? group.find((m) => m.entity?.type === "host") ?? n;
    for (const m of group) repOf.set(m.id, rep.id);
    membersOf.set(rep.id, group);
  }
  if (repOf.size) {
    list = list.filter((n) => (repOf.get(n.id) ?? n.id) === n.id);
    const seen = new Set<string>();
    const merged: Edge[] = [];
    for (const e of links) {
      const a = (e.source as Node).id, b = (e.target as Node).id;
      const s = repOf.get(a) ?? a, t = repOf.get(b) ?? b;
      if (s === t || seen.has(`${s}>${t}`)) continue;
      seen.add(`${s}>${t}`);
      merged.push(s === a && t === b ? e : { key: `${s}>${t}`, kind: e.kind, kinds: e.kinds, source: o.nodes.get(s)!, target: o.nodes.get(t)! });
    }
    links = merged;
  }
  return { list, links, repOf, membersOf };
}

/** Above CLUSTER_ABOVE objects, objects of one type in one area are drawn as one cluster
 * (bloom/clusters.ts), never those ``keep`` names (the start, the selected one, one expanded,
 * highlighted, on a path or greyed). A cluster opens on request. ``clusterNodes`` holds the
 * cluster objects between draws (their place is kept); those no longer drawn are dropped. */
export function clustered(list: Node[], links: Edge[], o: {
  keep: (n: Node) => boolean; openClusters: Set<string>; nodes: Map<string, Node>; clusterNodes: Map<string, Node>;
  sizedStage?: string; sizeRef?: number;
}) {
  const clusterIdOf = new Map<string, string>();
  const cl = clusterOf(list.filter((n) => !n.bundle).map((n) => ({ id: n.id, stage: n.stage, type: n.entity?.type ?? "", keep: o.keep(n) })), o.openClusters);
  const shownClusters = new Set<string>();
  if (cl.size) {
    const groups = new Map<string, Node[]>();
    for (const n of list) { const k = cl.get(n.id); if (k) { const g = groups.get(k); if (g) g.push(n); else groups.set(k, [n]); } }
    for (const [k, ms] of groups) {
      const cid = `cluster:${k}`;
      let c = o.clusterNodes.get(cid);
      if (!c) { c = { id: cid, stage: ms[0].stage, label: "", weight: 0 }; o.clusterNodes.set(cid, c); }
      const type = ms[0].entity?.type ?? "";
      c.cluster = { key: k, type, members: ms };
      c.label = `${ms.length.toLocaleString()} ${pluralTypeLabel(type as Entity["type"]).toLowerCase()}`;
      // At a member, not the members' middle (which around a hub is the hub itself).
      // Clear of the objects drawn on their own (a hub above all), so it and its label show.
      // Bundles and the groups placed before it count too.
      const others = [...list.filter((x) => !cl.has(x.id)), ...[...shownClusters].map((id) => o.clusterNodes.get(id)!)];
      const at = clearOf(groupAt(ms), groupRadius(ms.length, "group"), others.map((x) => ({ x: x.x, y: x.y, r: radius(x, o.sizedStage, o.sizeRef) })));
      c.x = at.x; c.y = at.y;
      for (const m of ms) clusterIdOf.set(m.id, cid);
      shownClusters.add(cid);
    }
    list = [...list.filter((n) => !cl.has(n.id)), ...[...shownClusters].map((id) => o.clusterNodes.get(id)!)];
    const seen = new Set<string>();
    const merged: Edge[] = [];
    for (const e of links) {
      const a = (e.source as Node).id, b = (e.target as Node).id;
      const s = clusterIdOf.get(a) ?? a, t = clusterIdOf.get(b) ?? b;
      if (s === t) continue;
      const key = `${s}>${t}`;
      const had = merged.find((x) => x.key === key);
      if (had) { for (const k of e.kinds) if (!had.kinds.includes(k)) had.kinds.push(k); continue; }
      if (seen.has(key)) continue;
      seen.add(key);
      merged.push(s === a && t === b ? e : { key, kind: e.kind, kinds: [...e.kinds], source: o.nodes.get(s) ?? o.clusterNodes.get(s)!, target: o.nodes.get(t) ?? o.clusterNodes.get(t)! });
    }
    links = merged;
  }
  for (const id of [...o.clusterNodes.keys()]) if (!shownClusters.has(id)) o.clusterNodes.delete(id);
  return { list, links, clusterIdOf };
}

/** The three steps in order: filters, then machines, then clusters. ``keep`` (never in a
 * cluster) also gets the greyed objects and the machines drawn as one. */
export function shownGraph(all: Node[], links: Edge[], o: {
  filtersOn: boolean; roots: Iterable<string>; passes: (n: Node) => boolean; hiddenKinds: Set<string>;
  sameMachine?: (id: string) => string[]; nodes: Map<string, Node>; startId?: string;
  keep: (n: Node, context: Set<string>, membersOf: Map<string, Node[]>) => boolean;
  openClusters: Set<string>; clusterNodes: Map<string, Node>; sizedStage?: string; sizeRef?: number;
}): Shown {
  let list = all;
  let context = new Set<string>();
  let unreachable = 0;
  if (o.filtersOn) ({ list, links, context, unreachable } = filtered(all, links, o));
  let repOf = new Map<string, string>();
  let membersOf = new Map<string, Node[]>();
  if (o.sameMachine) ({ list, links, repOf, membersOf } = groupedByMachine(list, links, { sameMachine: o.sameMachine, nodes: o.nodes, startId: o.startId }));
  const c = clustered(list, links, { ...o, keep: (n) => o.keep(n, context, membersOf) });
  return { list: c.list, links: c.links, context, unreachable, repOf, membersOf, clusterIdOf: c.clusterIdOf };
}
