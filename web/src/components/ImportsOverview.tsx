import { scrollBehavior } from "../lib/motion";

/** One line on what a Build page import holds, for the overview at the top of Imports. */
export interface ImportSummary {
  text: string;
  /** Something to look at (warning) or to fix (critical); none when all is well or empty. */
  tone?: "warning" | "critical";
}

export interface ImportItem {
  /** The card's element id. */
  id: string;
  title: string;
  summary: ImportSummary | null | undefined;
}

const MARK = { warning: "⚠", critical: "✖" } as const;

/** Each import, what it holds, and a way to its card: the Imports tab at a glance. */
export function ImportsOverview({ items }: { items: ImportItem[] }) {
  const go = (id: string) => {
    const card = document.getElementById(id);
    if (!card) return;
    card.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
    const h = card.querySelector<HTMLElement>("h2");
    if (h) {
      if (!h.hasAttribute("tabindex")) h.setAttribute("tabindex", "-1");
      h.focus({ preventScroll: true });
    }
  };
  return (
    <ul className="imports-overview" aria-label="Imports">
      {items.map((i) => (
        <li key={i.id} className={i.summary?.tone ? `is-${i.summary.tone}` : undefined}>
          <button type="button" className="link-btn" onClick={() => go(i.id)}>{i.title}</button>
          <span className="small">
            {i.summary?.tone && <span className="imports-mark" aria-hidden="true">{MARK[i.summary.tone]} </span>}
            {i.summary ? i.summary.text : <span className="muted">reading…</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}
