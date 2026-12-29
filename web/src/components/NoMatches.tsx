import type { ReactNode } from "react";

/** What a filtered list shows when no row matches: the same words and the same way out on
 * every page, where some showed a bare header row and others nothing at all. */
export function NoMatches({ noun = "row", onClear, children }: {
  /** What the list holds, in the singular ("finding"). */
  noun?: string;
  /** Clears the filters; with none, only the sentence shows. */
  onClear?: () => void;
  /** Said instead of "No … matches these filters." */
  children?: ReactNode;
}) {
  return (
    <p className="muted no-matches" role="status">
      {children ?? <>No {noun} matches these filters.</>}
      {onClear && <>{" "}<button type="button" className="link-btn" onClick={onClear}>Clear filters</button></>}
    </p>
  );
}

/** Said over parts of a page that a filter bar does not narrow, while a filter is in force. */
export function NotFiltered({ children }: { children?: ReactNode }) {
  return <p className="muted small not-filtered">{children ?? "Not limited by the filters above."}</p>;
}
