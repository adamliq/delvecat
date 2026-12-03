import { useState, type ReactNode } from "react";

const PAGE = 200;

/**
 * A list that shows its first few items, then pages of 200 on request. Lists of what an
 * object reaches (impact, risk) can run to tens of thousands: rendering them all, even
 * inside a closed <details>, froze the page.
 */
export function PagedList<T>({ items, render, first = 10, className = "plain-list" }: {
  items: T[];
  render: (item: T) => ReactNode;
  first?: number;
  className?: string;
}) {
  const [shown, setShown] = useState(first);
  const n = Math.min(shown, items.length);
  return (
    <>
      <ul className={className}>{items.slice(0, n).map(render)}</ul>
      {items.length > n && (
        <p className="small">
          <button type="button" className="btn btn-small" onClick={() => setShown(n + PAGE)}>
            Show {Math.min(PAGE, items.length - n).toLocaleString()} more of {(items.length - n).toLocaleString()}
          </button>
        </p>
      )}
    </>
  );
}
