import { useEffect, useRef, useState, type ReactNode } from "react";
import { isPrinting, usePrinting } from "../lib/printing";

/** A <details> whose contents are built only once it is opened: a page with thousands
 * of collapsed panels then costs one summary each, not every panel's contents.
 * With `open` and `onOpenChange` the caller holds whether it is open (to keep only a few
 * open at once); otherwise it holds that itself, starting from `initiallyOpen`. */
export function LazyDetails({ summary, className, children, initiallyOpen = false, open: held, onOpenChange, title }: {
  summary: ReactNode; className?: string; children: () => ReactNode; initiallyOpen?: boolean;
  open?: boolean; onOpenChange?: (open: boolean) => void; title?: string;
}) {
  const [own, setOwn] = useState(initiallyOpen);
  const open = held ?? own;
  const ref = useRef<HTMLDetailsElement>(null);
  // Printed reports show every panel open; afterwards each goes back to how it was.
  const printing = usePrinting();
  useEffect(() => {
    if (ref.current && ref.current.open !== (printing || open)) ref.current.open = printing || open;
  }, [printing, open]);
  return (
    <details ref={ref} className={className} title={title} onToggle={(e) => {
      if (isPrinting()) return;
      const now = e.currentTarget.open;
      if (now === open) return;
      if (held === undefined) setOwn(now);
      onOpenChange?.(now);
    }}>
      <summary>{summary}</summary>
      {(open || printing) && children()}
    </details>
  );
}
