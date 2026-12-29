import { useRef, useState } from "react";

/** A graph's pan and zoom: where the drawing is moved to, and how far it is scaled. */
export interface View { x: number; y: number; k: number }

export const viewTransform = (v: View) => `translate(${v.x},${v.y}) scale(${v.k})`;

/** The view (pan and zoom) is applied to the drawing directly while it moves, and kept in
 * state only when a gesture ends: a large graph is not redrawn for every pointer move.
 * ``stage`` is the group the view moves; ``setViewState`` keeps the view now (a redraw). */
export function useGraphView() {
  const [, setViewState] = useState<View>({ x: 0, y: 0, k: 1 });
  const viewRef = useRef<View>({ x: 0, y: 0, k: 1 });
  const stage = useRef<SVGGElement>(null);
  const applyView = (v: View) => {
    viewRef.current = v;
    stage.current?.setAttribute("transform", viewTransform(v));
  };
  const setView = (f: View | ((v: View) => View)) => {
    const v = typeof f === "function" ? f(viewRef.current) : f;
    applyView(v);
    setViewState(v);
  };
  const commitView = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  /** Keep the view once a wheel turn stops (not at every step of it). */
  const settleView = () => {
    clearTimeout(commitView.current);
    commitView.current = setTimeout(() => setViewState(viewRef.current), 150);
  };
  return { viewRef, stage, applyView, setView, setViewState, settleView };
}
