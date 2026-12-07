/**
 * Where each object's label goes: to the side with the most room (right, left, below,
 * above, then a little higher or lower to the side), clear of other objects and labels,
 * and of links where it can. A label with no room is hidden (shown on hover) unless its
 * object is kept (the selected one). Pure: the graph measures the labels and applies the
 * result. Objects, links and placed labels are kept in a grid so each label looks only at
 * what is near (400 objects place in a few milliseconds).
 */
import { crosses, overlaps, type Box } from "./geometry";

export interface LabelItem {
  id: string; x: number; y: number;
  /** The object's radius, rings included. */
  r: number;
  /** The label's width. */
  width: number;
  weight: number;
  /** Always shown (the selected object). */
  keep?: boolean;
  /** Placed before the others (in focus, bundles, the largest). */
  prio?: boolean;
  /** The object has a label to place (others only take room). */
  labelled?: boolean;
}
export interface Placement { x: number; y: number; anchor: "start" | "middle" | "end"; off: boolean }

const CELL = 80;
type Item = { box: Box; kind: "node" | "label" | "link"; id?: string; seg?: [number, number, number, number] };

/** ``scale``: how much larger than usual the labels are drawn (zoomed out, they keep their
 * size on screen, so they take more room and fewer fit). */
export function placeLabels(items: LabelItem[], links: [number, number, number, number][], scale = 1): Map<string, Placement> {
  const grid = new Map<string, Item[]>();
  const add = (box: Box, item: Item) => {
    for (let gx = Math.floor(box[0] / CELL); gx <= Math.floor(box[2] / CELL); gx++)
      for (let gy = Math.floor(box[1] / CELL); gy <= Math.floor(box[3] / CELL); gy++) {
        const k = `${gx},${gy}`; const l = grid.get(k); if (l) l.push(item); else grid.set(k, [item]);
      }
  };
  for (const n of items) { const box: Box = [n.x - n.r, n.y - n.r, n.x + n.r, n.y + n.r]; add(box, { box, kind: "node", id: n.id }); }
  for (const seg of links) {
    const box: Box = [Math.min(seg[0], seg[2]), Math.min(seg[1], seg[3]), Math.max(seg[0], seg[2]), Math.max(seg[1], seg[3])];
    // A very long link spans too many cells to be worth filing.
    if (((box[2] - box[0]) / CELL) * ((box[3] - box[1]) / CELL) > 400) continue;
    add(box, { box, kind: "link", seg });
  }
  const near = (box: Box) => {
    const seen = new Set<Item>(), out: Item[] = [];
    for (let gx = Math.floor(box[0] / CELL); gx <= Math.floor(box[2] / CELL); gx++)
      for (let gy = Math.floor(box[1] / CELL); gy <= Math.floor(box[3] / CELL); gy++)
        for (const it of grid.get(`${gx},${gy}`) ?? []) if (!seen.has(it)) { seen.add(it); out.push(it); }
    return out;
  };
  const out = new Map<string, Placement>();
  const order = items.filter((n) => n.labelled !== false)
    .sort((a, b) => Number(!!b.keep) - Number(!!a.keep) || Number(!!b.prio) - Number(!!a.prio) || b.weight - a.weight);
  for (const n of order) {
    const { x, y, r: k } = n;
    const w = n.width * scale, a = 9 * scale, d = 4 * scale, h = 12 * scale; // ascent, descent, line
    const sides: [number, number, Placement["anchor"], Box][] = [
      [k + 4, d, "start", [x + k + 4, y - a, x + k + 4 + w, y + d]],
      [-k - 4, d, "end", [x - k - 4 - w, y - a, x - k - 4, y + d]],
      [0, k + 3 + a + 1, "middle", [x - w / 2, y + k + 3, x + w / 2, y + k + 3 + h]],
      [0, -k - 3 - d, "middle", [x - w / 2, y - k - 3 - h, x + w / 2, y - k - 3]],
      [k + 4, -k - 2, "start", [x + k + 4, y - k - 2 - h, x + k + 4 + w, y - k - 2]],
      [k + 4, k - 2 + h, "start", [x + k + 4, y + k - 2, x + k + 4 + w, y + k - 2 + h]],
      [-k - 4, -k - 2, "end", [x - k - 4 - w, y - k - 2 - h, x - k - 4, y - k - 2]],
      [-k - 4, k - 2 + h, "end", [x - k - 4 - w, y + k - 2, x - k - 4, y + k - 2 + h]],
      [0, k + 3 + h + 2 + a + 1, "middle", [x - w / 2, y + k + 3 + h + 2, x + w / 2, y + k + 3 + 2 * h + 2]],
    ];
    let best = sides[0], score = Infinity;
    for (const [i, side] of sides.entries()) {
      // The four sides first: a label off a corner is less clearly the object's.
      let sc = i < 4 ? 0 : 2;
      // With a little room between labels (the box is a shade smaller than the text).
      const pad = 2 * scale; // the gap keeps its size on screen too
      const padded: Box = [side[3][0] - pad, side[3][1] - pad, side[3][2] + pad, side[3][3] + pad];
      for (const it of near(padded)) {
        if (it.kind === "node") { if (it.id !== n.id && overlaps(side[3], it.box)) sc += 10; }
        else if (it.kind === "label") { if (overlaps(padded, it.box)) sc += 10; }
        // A label across several links is hard to read: four or more and it waits for hover.
        else if (overlaps(side[3], it.box) && crosses(side[3], ...it.seg!)) sc += 3;
      }
      if (sc < score) { score = sc; best = side; }
      if (sc === 0) break;
    }
    const off = score >= 10 && !n.keep;
    out.set(n.id, { x: best[0], y: best[1], anchor: best[2], off });
    if (!off) add(best[3], { box: best[3], kind: "label" });
  }
  return out;
}
