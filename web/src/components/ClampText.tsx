import { useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { usePrinting } from "../lib/printing";

/** Long text cut to a few lines, with "Show all" when there is more (and "Show less"
 * after). Printed pages show it whole. */
export function ClampText({ lines, children, className, as = "div", label = "all", block = false }: {
  lines: number; children: ReactNode; className?: string; as?: "div" | "p"; label?: string;
  /** Code blocks and other boxes: cut by height (line-clamp only cuts flowing text). */
  block?: boolean;
}) {
  const ref = useRef<HTMLElement>(null);
  const [whole, setWhole] = useState(false);
  const [more, setMore] = useState(false);
  const printing = usePrinting();
  useLayoutEffect(() => {
    const el = ref.current;
    if (el && !whole) setMore(el.scrollHeight > el.clientHeight + 2);
  }, [children, whole, lines]);
  const Tag = as;
  const clamped = !whole && !printing;
  return (
    <>
      <Tag
        ref={ref as never}
        className={`${className ?? ""}${clamped ? (block ? " clamp-box" : " clamp") : ""}`.trim() || undefined}
        style={clamped ? ((block ? { maxHeight: `${lines * 1.5 + 1.2}em` } : { WebkitLineClamp: lines, lineClamp: lines }) as CSSProperties) : undefined}
      >
        {children}
      </Tag>
      {(more || whole) && !printing && (
        <button type="button" className="link-btn small clamp-toggle" aria-expanded={whole} onClick={() => setWhole(!whole)}>
          {whole ? "Show less" : `Show ${label}`}
        </button>
      )}
    </>
  );
}
