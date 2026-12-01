/**
 * What the graph draws when filters are on: every object that passes them and that the
 * start still reaches (over link types not hidden), and, greyed, the objects a filter hides
 * but that join those to the start, so nothing floats unconnected. Paths through objects
 * that pass are preferred (a 0-1 search: a hidden object on the way costs 1). Pure.
 */
export interface FilterInput {
  /** Each link with every kind of relationship it stands for: hidden only when all are. */
  links: { a: string; b: string; kinds: string[] }[];
  roots: Iterable<string>;
  /** Ids of every object held. */
  ids: Set<string>;
  /** Ids of the objects the filters let through. */
  passing: Set<string>;
  hiddenKinds: Set<string>;
}
export interface FilterView {
  /** Objects shown as they are. */
  keep: Set<string>;
  /** Objects hidden by a filter, shown greyed to keep the links. */
  context: Set<string>;
  /** Objects that pass but are reached only through a hidden link type. */
  unreachable: number;
}

export function filterView({ links, roots, ids, passing, hiddenKinds }: FilterInput): FilterView {
  const adj = new Map<string, string[]>();
  for (const { a, b, kinds } of links) {
    if (kinds.every((k) => hiddenKinds.has(k))) continue;
    const la = adj.get(a); if (la) la.push(b); else adj.set(a, [b]);
    const lb = adj.get(b); if (lb) lb.push(a); else adj.set(b, [a]);
  }
  const cost = new Map<string, number>(), parent = new Map<string, string>();
  let now = [...roots].filter((id) => ids.has(id));
  for (const id of now) cost.set(id, 0);
  for (let c = 0; now.length; c++) {
    const next: string[] = [];
    for (let i = 0; i < now.length; i++) {
      const id = now[i];
      if (cost.get(id) !== c) continue;
      for (const nb of adj.get(id) ?? []) {
        const nc = c + (passing.has(nb) ? 0 : 1);
        if (cost.has(nb) && cost.get(nb)! <= nc) continue;
        cost.set(nb, nc); parent.set(nb, id);
        if (nc === c) now.push(nb); else next.push(nb);
      }
    }
    now = next;
  }
  const keep = new Set<string>(), context = new Set<string>();
  let unreachable = 0;
  for (const id of passing) {
    if (!cost.has(id)) { unreachable++; continue; }
    keep.add(id);
    for (let p = parent.get(id); p && !keep.has(p) && !context.has(p); p = parent.get(p)) {
      if (passing.has(p)) keep.add(p); else context.add(p);
    }
  }
  return { keep, context, unreachable };
}
