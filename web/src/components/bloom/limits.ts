/**
 * Limits and small decisions of the bloom graph, kept pure so they can be tested.
 *
 * What is drawn (objects, groups and bundles each count once) is capped at MAX_DRAWN; what is
 * held (every object, those inside a group too: all of them are laid out) at MAX_HELD. A group
 * counts once on screen, so the graph can hold more objects than it draws.
 */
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
    if (tail.length >= Math.min(8, n / 3)) return `…${tail}`;
    return `…${s.slice(-(n - 1))}`;
  }
  return `${s.slice(0, n - 1)}…`;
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
