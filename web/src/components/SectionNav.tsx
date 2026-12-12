import { useEffect, useState } from "react";
import { scrollBehavior } from "../lib/motion";

/** "On this page": links to the sections (h2) of the overview that follows it, kept in
 * view while scrolling. Sections are found after rendering, so any panel can add one. */
export function SectionNav({ deps }: { deps: string }) {
  const [items, setItems] = useState<{ id: string; title: string }[]>([]);
  useEffect(() => {
    const root = document.querySelector("[data-sections]");
    if (!root) return;
    const read = () => {
      // Not those of a hidden tab.
      const heads = [...root.querySelectorAll<HTMLHeadingElement>("section > h2")].filter((h) => !h.closest("[hidden]"));
      const used = new Set<string>();
      const next = heads.map((h) => {
        // data-nav names a heading whose text has a number in the middle ("Puts 2 objects at risk").
        const title = (h.dataset.nav ?? h.firstChild?.textContent ?? h.textContent ?? "").trim();
        // A heading with an id of its own (a section's aria-labelledby names it) keeps it.
        let id = h.id && !h.id.startsWith("s-") && !used.has(h.id) ? h.id
          : `s-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
        while (used.has(id)) id += "-";
        used.add(id);
        if (h.id !== id) h.id = id;
        return { id, title };
      });
      // Only when the sections changed: the nav itself is inside the root it watches.
      setItems((prev) => (prev.length === next.length && prev.every((x, i) => x.id === next[i].id) ? prev : next));
    };
    read();
    // Sections that appear later (a panel that loads its data first) join the list.
    if (typeof MutationObserver === "undefined") return;
    let frame = 0;
    const later = () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; read(); }); };
    const watch = new MutationObserver(later);
    watch.observe(root, { childList: true, subtree: true });
    return () => { watch.disconnect(); cancelAnimationFrame(frame); };
  }, [deps]);
  if (items.length < 4) return null;
  return (
    <nav className="section-nav" aria-label="On this page">
      <span className="muted small">On this page:</span>
      {items.map((i) => (
        <button key={i.id} type="button" className="link-btn small"
          onClick={() => {
            const h = document.getElementById(i.id);
            if (!h) return;
            h.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
            // Keyboard and screen reader users carry on from the section, not from this nav.
            if (!h.hasAttribute("tabindex")) h.setAttribute("tabindex", "-1");
            h.focus({ preventScroll: true });
          }}>
          {i.title}
        </button>
      ))}
    </nav>
  );
}
