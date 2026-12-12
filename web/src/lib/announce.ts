/**
 * One live region for the whole page: controls that report what they just did (accept,
 * snooze, undo) write here, instead of each keeping its own empty role="status" span
 * (a Health page held 180 of them, which some screen readers handle badly).
 */
let region: HTMLElement | null = null;

function liveRegion(): HTMLElement {
  if (region?.isConnected) return region;
  region = document.createElement("div");
  region.setAttribute("role", "status");
  region.className = "visually-hidden";
  region.dataset.announcer = "";
  document.body.appendChild(region);
  return region;
}

/** Says the text to screen readers once; the same text again is said again. */
export function announce(text: string): void {
  if (typeof document === "undefined" || !text) return;
  const el = liveRegion();
  el.textContent = "";
  // A new text node a moment later, so a repeat of the same words still counts as a change.
  window.setTimeout(() => { el.textContent = text; }, 50);
}
