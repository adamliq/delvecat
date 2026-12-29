/** One Tab stop for a diagram (a roving tabindex, as the object graph has): Tab enters the
 * diagram once and leaves it, arrow keys move between its boxes, Home and End go to the
 * first and last. A hundred nodes each with tabIndex 0 took a hundred Tab presses to pass. */
import { useCallback, useRef, useState } from "react";
import { nearestInDirection, type Point } from "../components/bloom/geometry";

/** The node that takes Tab: the one last focused while it is still drawn, else the first. */
export function rovingStop(ids: readonly string[], last: string | undefined): string | undefined {
  return last !== undefined && ids.includes(last) ? last : ids[0];
}

/** Where a key moves focus from ``from``: Home and End to the ends of the order, an arrow to
 * the nearest node that way (``linked`` ones first); undefined when the key does not move. */
export function rovingMove(key: string, from: string, points: readonly Point[], linked: Set<string> = new Set()): string | undefined {
  if (!points.length) return undefined;
  if (key === "Home") return points[0].id;
  if (key === "End") return points[points.length - 1].id;
  const at = points.find((p) => p.id === from);
  return at ? nearestInDirection(at, [...points], key, linked) : undefined;
}

/** Props for each node of a diagram: ``node(id)`` gives its tabIndex, ref and focus handler;
 * ``keyDown(e, id, points)`` moves focus for the arrow keys, Home and End (true when it did). */
export function useRoving(ids: readonly string[]) {
  const [last, setLast] = useState<string | undefined>(undefined);
  const els = useRef(new Map<string, SVGElement | HTMLElement>());
  const stop = rovingStop(ids, last);
  const node = useCallback((id: string) => ({
    tabIndex: id === stop ? 0 : -1,
    ref: (el: SVGElement | HTMLElement | null) => { if (el) els.current.set(id, el); else els.current.delete(id); },
    onFocus: () => setLast(id),
  }), [stop]);
  const keyDown = (e: { key: string; preventDefault: () => void }, id: string, points: readonly Point[], linked?: Set<string>): boolean => {
    const to = rovingMove(e.key, id, points, linked);
    if (to === undefined) return false;
    e.preventDefault();
    els.current.get(to)?.focus();
    return true;
  };
  return { stop, node, keyDown };
}

/** The cell a key moves to in a grid of ``rows`` by ``cols`` (a matrix with one Tab stop):
 * arrows one cell, Home and End the ends of the row, with Ctrl the first and last cell;
 * undefined for a key that does not move. */
export function gridMove(key: string, at: readonly [number, number], rows: number, cols: number, ctrl = false): [number, number] | undefined {
  if (rows <= 0 || cols <= 0) return undefined;
  const r = Math.min(at[0], rows - 1), c = Math.min(at[1], cols - 1);
  switch (key) {
    case "ArrowUp": return [Math.max(0, r - 1), c];
    case "ArrowDown": return [Math.min(rows - 1, r + 1), c];
    case "ArrowLeft": return [r, Math.max(0, c - 1)];
    case "ArrowRight": return [r, Math.min(cols - 1, c + 1)];
    case "Home": return ctrl ? [0, 0] : [r, 0];
    case "End": return ctrl ? [rows - 1, cols - 1] : [r, cols - 1];
    default: return undefined;
  }
}
