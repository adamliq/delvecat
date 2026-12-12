/** Motion the viewer asked to reduce (R-57): the system's "reduce motion" setting. */
export function reducedMotion(): boolean {
  try {
    return !!globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

/** Scrolling to a part of the page: smooth, or a jump when motion is reduced. */
export const scrollBehavior = (): ScrollBehavior => (reducedMotion() ? "auto" : "smooth");

/** Jump to a part of the page and take keyboard focus there (its heading), so the next Tab goes
 * on from it rather than from the link that was used. */
export function jumpTo(el: HTMLElement | null | undefined): void {
  if (!el) return;
  el.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  const target = el.matches("h1, h2, h3, h4") ? el : el.querySelector<HTMLElement>("h2, h3, h4") ?? el;
  if (!target.hasAttribute("tabindex") && !target.matches("a, button, input, select, textarea, summary")) target.setAttribute("tabindex", "-1");
  target.focus({ preventScroll: true });
}
