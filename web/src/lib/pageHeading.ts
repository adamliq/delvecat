import { useEffect, useState } from "react";

/** The tab title for a page whose heading says ``h1`` (none: the app's name alone). */
export function titleFor(h1: string | null | undefined): string {
  const t = h1?.replace(/\s+/g, " ").trim();
  return t ? `${t} · Licoryx Delvecat` : "Licoryx Delvecat";
}

/** Calls ``found`` with the first h1 under ``root`` once there is one: at once, or when it
 * appears (a page that loads first). Watches only until then, for at most ``capMs``.
 * Returns a function that stops waiting. */
export function whenHeading(root: HTMLElement, found: (h1: HTMLElement) => void, capMs = 10_000): () => void {
  const now = root.querySelector<HTMLElement>("h1");
  if (now) { found(now); return () => undefined; }
  if (typeof MutationObserver === "undefined") return () => undefined;
  let frame = 0;
  const stop = () => { watch.disconnect(); clearTimeout(cap); cancelAnimationFrame(frame); };
  const look = () => {
    frame = 0;
    const h1 = root.querySelector<HTMLElement>("h1");
    if (h1) { stop(); found(h1); }
  };
  // Looked for once a frame at most, however many nodes a page adds while it renders.
  const watch = new MutationObserver(() => { if (!frame) frame = requestAnimationFrame(look); });
  watch.observe(root, { childList: true, subtree: true });
  const cap = setTimeout(stop, capMs);
  return stop;
}

/** The time now, again every ``ms`` (for "built 3 min ago" that stays true on an open page). */
export function useNow(ms = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}
