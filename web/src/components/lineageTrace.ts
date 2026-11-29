/** A line of a lineage drawing, from one node to the next (left to right). */
export interface TraceLine {
  key: string;
  ends: readonly string[];
}

/**
 * The lines on the paths through a node: what it comes from (walking against the lines) and
 * what it goes to (walking with them). Never both ways on one path, so a reader shared by
 * two fields does not light the other field, nor everything that field feeds.
 */
export function traceLines(lines: TraceLine[], node: string): Set<string> {
  const lit = new Set<string>();
  const from = new Map<string, TraceLine[]>();
  const to = new Map<string, TraceLine[]>();
  const add = (m: Map<string, TraceLine[]>, k: string, l: TraceLine) => {
    const list = m.get(k);
    if (list) list.push(l);
    else m.set(k, [l]);
  };
  for (const l of lines) {
    add(from, l.ends[0], l);
    add(to, l.ends[1], l);
  }
  for (const [next, far] of [[from, 1], [to, 0]] as const) {
    const seen = new Set([node]);
    const stack = [node];
    while (stack.length) {
      for (const l of next.get(stack.pop()!) ?? []) {
        lit.add(l.key);
        const k = l.ends[far];
        if (!seen.has(k)) {
          seen.add(k);
          stack.push(k);
        }
      }
    }
  }
  return lit;
}
