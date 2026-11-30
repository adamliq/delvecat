/**
 * A flow chart's model from weighted steps between columns: the largest nodes of each column
 * are kept, the rest grouped as Other, and links between the same nodes added up.
 */

export interface SankeyNode { key: string; label: string; col: number; value: number }
export interface SankeyLink { from: string; to: string; value: number }
export interface Sankey { columns: string[]; nodes: SankeyNode[]; links: SankeyLink[] }

export const OTHER = "Other";

/** Collects steps: `add(col, from, to, value)` is a flow from `from` in column `col` to `to`
 * in the next column. */
export class SankeyBuilder {
  private raw = new Map<string, number>();
  constructor(private columns: string[], private top: number[]) {}

  add(col: number, from: string, to: string, value: number) {
    if (!(value > 0)) return;
    const k = `${col}\u0000${from}\u0000${to}`;
    this.raw.set(k, (this.raw.get(k) ?? 0) + value);
  }

  build(): Sankey {
    const { columns, top, raw } = this;
    const totals = columns.map(() => new Map<string, number>());
    for (const [k, v] of raw) {
      const [c, from, to] = k.split("\u0000");
      const col = Number(c);
      totals[col].set(from, (totals[col].get(from) ?? 0) + v);
      totals[col + 1].set(to, (totals[col + 1].get(to) ?? 0) + v);
    }
    const keep = totals.map((t, col) => new Set([...t.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, top[col] ?? Infinity).map(([n]) => n)));
    const key = (col: number, n: string) => `${col}:${keep[col].has(n) ? n : OTHER}`;
    const links = new Map<string, SankeyLink>();
    for (const [k, v] of raw) {
      const [c, from, to] = k.split("\u0000");
      const col = Number(c);
      const f = key(col, from), t = key(col + 1, to);
      const l = links.get(`${f}>${t}`) ?? { from: f, to: t, value: 0 };
      l.value += v;
      links.set(`${f}>${t}`, l);
    }
    const out = new Map<string, number>(), inn = new Map<string, number>();
    for (const l of links.values()) {
      out.set(l.from, (out.get(l.from) ?? 0) + l.value);
      inn.set(l.to, (inn.get(l.to) ?? 0) + l.value);
    }
    const nodes: SankeyNode[] = [...new Set([...out.keys(), ...inn.keys()])].map((k) => ({
      key: k, label: k.slice(k.indexOf(":") + 1), col: Number(k.slice(0, k.indexOf(":"))), value: Math.max(out.get(k) ?? 0, inn.get(k) ?? 0),
    }));
    nodes.sort((a, b) => a.col - b.col || (a.label === OTHER ? 1 : b.label === OTHER ? -1 : b.value - a.value || a.label.localeCompare(b.label)));
    const order = new Map(nodes.map((n, i) => [n.key, i]));
    const sorted = [...links.values()].sort((a, b) => order.get(a.from)! - order.get(b.from)! || order.get(a.to)! - order.get(b.to)!);
    return { columns, nodes, links: sorted };
  }
}
