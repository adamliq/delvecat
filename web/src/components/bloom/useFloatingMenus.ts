import { useEffect } from "react";

/** The graph's Types, Links and Download menus float over the graph: a tap outside or Escape
 * closes them, so they never sit on top of the toolbar they opened from. */
export function useFloatingMenus(): void {
  useEffect(() => {
    const open = () => [...document.querySelectorAll<HTMLDetailsElement>("details.bloom-types[open], details.bloom-download[open]")];
    const onDown = (e: PointerEvent) => { for (const d of open()) if (!d.contains(e.target as globalThis.Node)) d.open = false; };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      for (const d of open()) {
        if (!d.contains(document.activeElement)) { d.open = false; continue; }
        d.open = false; d.querySelector("summary")?.focus(); e.stopPropagation();
      }
    };
    // Opened near an edge of the window (Download sits at the left on a phone), the menu opens
    // towards the side with room rather than off the screen.
    const onToggle = (e: Event) => {
      const d = e.target as HTMLElement;
      if (!(d instanceof HTMLDetailsElement) || !d.open || !d.matches(".bloom-types, .bloom-download")) return;
      delete d.dataset.side;
      const menu = d.querySelector<HTMLElement>(":scope > :not(summary)"); if (!menu) return;
      const r = menu.getBoundingClientRect(), w = document.documentElement.clientWidth;
      if (r.left < 4) d.dataset.side = "left"; else if (r.right > w - 4) d.dataset.side = "right";
      // Opened at the foot of the screen (Types on a phone): scrolled up into view, not left unseen.
      if (r.bottom > window.innerHeight) menu.scrollIntoView({ block: "nearest" });
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    document.addEventListener("toggle", onToggle, true);
    return () => { document.removeEventListener("pointerdown", onDown); document.removeEventListener("keydown", onKey); document.removeEventListener("toggle", onToggle, true); };
  }, []);
}
