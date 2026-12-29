import { useLayoutEffect, useRef, useState, type ReactNode } from "react";

/**
 * Holds a diagram drawn in a fixed coordinate space (``width`` units across) at a size where
 * its text stays readable: never blown up past ``maxScale`` (a small diagram is not a
 * poster), never shrunk below ``minScale`` (it scrolls sideways instead), and, given a
 * ``fallback``, shown as that (a list, say) when the box is narrower than ``fallbackBelow``.
 */
export function ResponsiveDiagram({ width, children, fallback, fallbackBelow = 600, minScale = 0.7, maxScale = 1.15 }: {
  width: number; children: ReactNode; fallback?: ReactNode; fallbackBelow?: number; minScale?: number; maxScale?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [avail, setAvail] = useState(0);
  const [forceDiagram, setForceDiagram] = useState(false);
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    setAvail(el.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setAvail(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  // Not measured yet (or no layout, as in tests): draw at the box's width.
  const known = avail > 0;
  const list = known && fallback !== undefined && avail < fallbackBelow && !forceDiagram;
  const drawn = known ? Math.min(width * maxScale, Math.max(avail, width * minScale)) : undefined;
  return (
    <div ref={box} className="responsive-diagram">
      {list ? (
        <>
          {fallback}
          <button type="button" className="link-btn small" onClick={() => setForceDiagram(true)}>Show the diagram</button>
        </>
      ) : (
        <div className={drawn && drawn > avail ? "responsive-diagram-scroll" : undefined} tabIndex={drawn && drawn > avail ? 0 : undefined}
          role={drawn && drawn > avail ? "region" : undefined} aria-label={drawn && drawn > avail ? "Diagram, scrolls sideways" : undefined}>
          <div style={{ width: drawn ?? "100%" }}>{children}</div>
        </div>
      )}
    </div>
  );
}
