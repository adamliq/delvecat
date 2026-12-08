/**
 * What this browser tab uses, as far as a page may know. Browsers hide a tab's real memory
 * from pages: Chrome and Edge give the JavaScript heap (performance.memory, non-standard;
 * rounded unless the page is cross-origin isolated), and not the SQL console's worker,
 * layout or graphics. Firefox and Safari give nothing. What the app keeps on disk in the
 * browser (navigator.storage.estimate) is given by every current browser.
 */
export interface BrowserUsage {
  /** JavaScript heap in use, and the most the browser lets it grow to (bytes). */
  heap?: { used: number; limit: number };
  /** Disk used by this site in the browser, and its quota (bytes). */
  storage?: { used: number; quota: number };
}

interface ChromeMemory {
  usedJSHeapSize: number;
  jsHeapSizeLimit: number;
}

export function heapNow(perf: Performance | undefined = globalThis.performance): BrowserUsage["heap"] {
  const m = (perf as (Performance & { memory?: ChromeMemory }) | undefined)?.memory;
  return m && m.usedJSHeapSize > 0 && m.jsHeapSizeLimit > 0 ? { used: m.usedJSHeapSize, limit: m.jsHeapSizeLimit } : undefined;
}

export async function storageNow(storage: StorageManager | undefined = globalThis.navigator?.storage): Promise<BrowserUsage["storage"]> {
  try {
    const e = await storage?.estimate?.();
    return e && typeof e.usage === "number" && typeof e.quota === "number" && e.quota > 0 ? { used: e.usage, quota: e.quota } : undefined;
  } catch {
    return undefined;
  }
}

/** Bytes as MB below a gigabyte, else GB with one decimal. */
export function fmtBytes(n: number): string {
  const mb = n / 1024 / 1024;
  return mb < 1000 ? `${Math.max(1, Math.round(mb)).toLocaleString()} MB` : `${(mb / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} GB`;
}
