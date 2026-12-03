/** Keyboard shortcuts of the whole page, and how to name them on this computer. */

type Nav = { platform?: string; userAgentData?: { platform?: string } };

/** Whether this is a Mac (or an iPad or iPhone with a keyboard): ⌘ rather than Ctrl. */
export function isMac(nav: Nav | undefined = typeof navigator !== "undefined" ? (navigator as Nav) : undefined): boolean {
  const p = nav?.userAgentData?.platform || nav?.platform || "";
  return /mac|iphone|ipad|ipod/i.test(p);
}

type Key = Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey" | "shiftKey" | "defaultPrevented">;

/** The Go to palette's key: ⌘K on a Mac (where Ctrl+K deletes to the end of the line in a
 * text field), Ctrl+K elsewhere. Not when something else already handled the key. */
export function isPaletteKey(e: Key, mac = isMac()): boolean {
  if (e.defaultPrevented || e.altKey || e.shiftKey || e.key.toLowerCase() !== "k") return false;
  return mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
}

/** "/" to jump to the search box: not while typing, not with a modifier (Alt+/ and the like
 * type characters on some keyboards), not when something else already handled the key. */
export function isSearchKey(e: Key, typing: boolean): boolean {
  return e.key === "/" && !typing && !e.defaultPrevented && !e.metaKey && !e.ctrlKey && !e.altKey;
}

/** How the palette's key is written here. */
export const paletteKeyLabel = (mac = isMac()) => (mac ? "⌘K" : "Ctrl+K");
