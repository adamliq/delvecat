/** Geometry the graph's label placement and keyboard navigation share. Pure functions. */

/** A box: left, top, right, bottom. */
export type Box = [number, number, number, number];

export const overlaps = (a: Box, b: Box): boolean => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];

/** Whether a line from (x1, y1) to (x2, y2) crosses a box (Liang-Barsky). */
export function crosses(b: Box, x1: number, y1: number, x2: number, y2: number): boolean {
  let t0 = 0, t1 = 1;
  const dx = x2 - x1, dy = y2 - y1;
  for (const [p, q] of [[-dx, x1 - b[0]], [dx, b[2] - x1], [-dy, y1 - b[1]], [dy, b[3] - y1]]) {
    if (p === 0) { if (q < 0) return false; continue; }
    const r = q / p;
    if (p < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; }
  }
  return true;
}

export interface Point { id: string; x: number; y: number }

/** The object an arrow key moves to from ``from``: the nearest within 60 degrees of the
 * key's direction, the objects linked to it first (they count as 40% nearer). */
export function nearestInDirection(from: Point, others: Point[], key: string, linked: Set<string>): string | undefined {
  const dir = ({ ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] } as Record<string, [number, number]>)[key];
  if (!dir) return undefined;
  let best: string | undefined, score = Infinity;
  for (const m of others) {
    if (m.id === from.id) continue;
    const dx = m.x - from.x, dy = m.y - from.y, d = Math.hypot(dx, dy) || 1;
    const along = (dx * dir[0] + dy * dir[1]) / d;
    if (along < 0.5) continue;
    const sc = d * (2 - along) * (linked.has(m.id) ? 0.6 : 1);
    if (sc < score) { score = sc; best = m.id; }
  }
  return best;
}
