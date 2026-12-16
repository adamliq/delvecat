import { useEffect, useRef, useState, type ReactNode } from "react";
import { isPrinting, usePrinting } from "../lib/printing";

/** A <details> whose contents are built only once it is opened: a page with thousands
 * of collapsed panels then costs one summary each, not every panel's contents. */
export function LazyDetails({ summary, className, children, initiallyOpen = false }: { summary: ReactNode; className?: string; children: () => ReactNode; initiallyOpen?: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  const ref = useRef<HTMLDetailsElement>(null);
  // Printed reports show every panel open; afterwards each goes back to how it was.
  const printing = usePrinting();
  useEffect(() => {
    if (ref.current) ref.current.open = printing || open;
    // Only printing changes it here: the reader's own clicks set `open` through onToggle.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [printing]);
  return (
    <details ref={ref} className={className} onToggle={(e) => { if (!isPrinting()) setOpen(e.currentTarget.open); }}>
      <summary>{summary}</summary>
      {(open || printing) && children()}
    </details>
  );
}
