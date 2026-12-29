/**
 * Limits and small decisions of the bloom graph, kept pure so they can be tested.
 *
 * What is drawn (objects, groups and bundles each count once) is capped at MAX_DRAWN; what is
 * held (every object, those inside a group too: all of them are laid out) at MAX_HELD. A group
 * counts once on screen, so the graph can hold more objects than it draws.
 */
import { cutAtWord, cutStartAtWord } from "../../lib/cutText";
export const MAX_DRAWN = 400;
export const MAX_HELD = 1000;

/** How many more objects may join, or 0 (and why) when the graph is full. */
export function roomLeft(held: number, drawn: number): { room: number; why?: string } {
  if (drawn >= MAX_DRAWN) return { room: 0, why: `The graph draws ${MAX_DRAWN} objects at most: hide or fold some first.` };
  if (held >= MAX_HELD) return { room: 0, why: `The graph holds ${MAX_HELD.toLocaleString()} objects at most, groups included: hide or fold some first.` };
  // Each object that joins may be drawn on its own (a group opened stays open): count it so.
  return { room: Math.min(MAX_HELD - held, MAX_DRAWN - drawn) };
}

/**
 * A label at most ``n`` characters. A path or URL keeps its end (the file name tells sources
 * apart, their shared start does not): "…/introspection/disk_objects.log".
 */
export function shortLabel(s: string, n: number): string {
  if (s.length <= n) return s;
  if (/[/\\]/.test(s) && !/\s/.test(s.slice(-Math.min(s.length, n)))) {
    const parts = s.split(/(?=[/\\])/);
    let tail = "";
    for (let i = parts.length - 1; i >= 0; i--) {
      if (tail.length + parts[i].length > n - 1) break;
      tail = parts[i] + tail;
    }
    // "monitor:///var/log/x.log" splits into empty parts: one slash after the ellipsis.
    tail = tail.replace(/^[/\\]{2,}/, (m) => m[m.length - 1]);
    if (tail.length >= Math.min(8, n / 3)) return `…${tail}`;
    return cutStartAtWord(s, n);
  }
  // At a word boundary: the label is the visible part of the object's accessible name.
  return cutAtWord(s, n);
}

/**
 * Where a group of objects is drawn: at the member nearest the members' middle. Not the middle
 * itself: members spread around a hub average out to the hub's own position, and the group
 * would sit hidden under it.
 */
export function groupAt(members: { x?: number; y?: number }[]): { x: number; y: number } {
  if (!members.length) return { x: 0, y: 0 };
  const mx = members.reduce((t, m) => t + (m.x ?? 0), 0) / members.length;
  const my = members.reduce((t, m) => t + (m.y ?? 0), 0) / members.length;
  let best = members[0], d = Infinity;
  for (const m of members) {
    const dd = ((m.x ?? 0) - mx) ** 2 + ((m.y ?? 0) - my) ** 2;
    if (dd < d) { d = dd; best = m; }
  }
  return { x: best.x ?? 0, y: best.y ?? 0 };
}

/**
 * Which links carry their relationship written on them. Every link when 15 or fewer are drawn,
 * or when zoomed in with 40 or fewer on screen. Of the selected object's links: all when 15 or
 * fewer, else the first of each kind (each relationship said once, not 400 times).
 */
export function linkLabelRule(total: number, onScreen: number, zoom: number): boolean {
  return total <= 15 || (zoom >= 1.6 && onScreen <= 40);
}

/**
 * Move a group clear of the objects around it (``gap`` between edges), so it and its label
 * never sit on a hub. A few passes; each moves it straight away from the object too close.
 */
export function clearOf(at: { x: number; y: number }, r: number, others: { x?: number; y?: number; r: number }[], gap = 24): { x: number; y: number } {
  let { x, y } = at;
  for (let pass = 0; pass < 4; pass++) {
    let moved = false;
    for (const o of others) {
      const ox = o.x ?? 0, oy = o.y ?? 0, need = r + o.r + gap;
      let dx = x - ox, dy = y - oy;
      const d = Math.hypot(dx, dy);
      if (d >= need) continue;
      if (d < 1e-6) { dx = 1; dy = 0; } else { dx /= d; dy /= d; }
      x = ox + dx * need; y = oy + dy * need; moved = true;
    }
    if (!moved) break;
  }
  const clear = (px: number, py: number) => others.every((o) => Math.hypot(px - (o.x ?? 0), py - (o.y ?? 0)) >= r + o.r + gap - 1e-6);
  if (clear(x, y)) return { x, y };
  // Crowded (pushed off one object onto the next): the nearest free spot, ring by ring.
  for (let ring = 1; ring <= 60; ring++) {
    const d = ring * 12, steps = 8 + ring * 2;
    for (let i = 0; i < steps; i++) {
      const a = (i / steps) * 2 * Math.PI;
      const px = at.x + d * Math.cos(a), py = at.y + d * Math.sin(a);
      if (clear(px, py)) return { x: px, y: py };
    }
  }
  return { x, y };
}

/** A group's or bundle's size: larger with more members (log scale), so 5 and 500 differ. */
export function groupRadius(members: number, kind: "group" | "bundle"): number {
  const f = Math.min(1, Math.log10(Math.max(1, members)) / 3);
  return kind === "group" ? 14 + 12 * f : 11 + 8 * f;
}
