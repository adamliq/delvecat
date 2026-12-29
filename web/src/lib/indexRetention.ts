/**
 * How long the exchange index keeps events, read with your own session (a GET of the index's
 * settings; nothing is written), compared with how often the stacks send and with how far the
 * import looks back. Copies that age out before the next one arrives leave a stack with "No copy
 * in the index"; copies kept past the look-back are never read and only take space.
 */
import { splunkdUrl } from "./splunkSource";

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** How far back | delvecatimport and builds look for copies (exchange.LOOK_BACK, -30d). */
export const LOOK_BACK_DAYS = 30;
const DAY = 86_400;

/** The index's frozenTimePeriodInSecs, or null when it cannot be read here (not defined on this
 * Splunk, as when it lives on the indexers only, or not visible to you). */
export async function readRetention(index: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<number | null> {
  if (!/^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$/.test(index)) return null;
  try {
    const resp = await fetchFn(splunkdUrl(`/services/data/indexes/${encodeURIComponent(index)}?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
    if (!resp.ok) return null;
    const body = (await resp.json()) as { entry?: { content?: { frozenTimePeriodInSecs?: unknown } }[] };
    const value = Number(body.entry?.[0]?.content?.frozenTimePeriodInSecs);
    return Number.isFinite(value) && value > 0 ? Math.round(value) : null;
  } catch {
    return null;
  }
}

/** A length of time in whole days, or hours below two days. */
export function spanWords(seconds: number): string {
  if (seconds >= 2 * DAY) return `${Math.round(seconds / DAY)} days`;
  const hours = Math.max(1, Math.round(seconds / 3600));
  return `${hours} hour${hours === 1 ? "" : "s"}`;
}

/** What to say of the index's retention: a warning when copies can age out before the next one
 * arrives (shorter than twice the longest gap between copies), a note when it keeps them past the
 * look-back, or nothing. ``gaps``: seconds between copies, per sender (see ImportSender.sendGap). */
export function retentionAdvice(index: string, frozen: number | null, gaps: (number | undefined)[]): { tone: "warning" | "note"; text: string } | null {
  if (frozen === null) return null;
  const gap = Math.max(0, ...gaps.filter((g): g is number => typeof g === "number" && g > 0));
  if (gap > 0 && frozen < 2 * gap) {
    return {
      tone: "warning",
      text: `Index ${index} keeps events for ${spanWords(frozen)}, less than twice the time between copies (up to ${spanWords(gap)}): a copy can age out before the next one arrives, and its stack then shows "No copy in the index". Keep events for at least ${spanWords(2 * gap)} (frozenTimePeriodInSecs).`,
    };
  }
  if (frozen > LOOK_BACK_DAYS * DAY) {
    return {
      tone: "note",
      text: `Index ${index} keeps events for ${spanWords(frozen)}; imports look back ${LOOK_BACK_DAYS} days only, so older copies are never read and only take space. ${LOOK_BACK_DAYS} days or less is enough${gap > 0 ? ` (at least ${spanWords(2 * gap)}, twice the time between copies)` : ""}.`,
    };
  }
  return null;
}
