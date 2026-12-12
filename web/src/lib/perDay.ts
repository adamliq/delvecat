import type { DailySeries } from "./health";

/** Average of the last seven days of a daily series (a module of its own: index pages need it
 * without loading the whole data flow model). */
export function perDayOf(series: DailySeries | null, total?: number): number {
  if (series) {
    const last = series.counts.slice(-7);
    return last.reduce((a, b) => a + b, 0) / (last.length || 1);
  }
  return total ? total / 7 : 0;
}
