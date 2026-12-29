/** Charts said in words, for screen readers: a short summary in place of every point, and
 * the arrow-key stepping the time-series charts share. Pure functions. */
import { dayLabel } from "./health";

const whole = (n: number) => Math.round(n).toLocaleString("en-US");

/** Whether a series goes up, down or stays level: the average of its last third against its
 * first third, level within 10% (day-to-day noise is not a trend). */
export function trendWord(counts: number[]): "rising" | "falling" | "steady" {
  if (counts.length < 3) return "steady";
  const third = Math.max(1, Math.floor(counts.length / 3));
  const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
  const first = mean(counts.slice(0, third)), last = mean(counts.slice(-third));
  if (first === 0) return last > 0 ? "rising" : "steady";
  const change = (last - first) / first;
  return change > 0.1 ? "rising" : change < -0.1 ? "falling" : "steady";
}

/** "14 days, 2026-11-01 to 2026-11-14: latest 1,234 events, average 1,100 a day, from 800
 * to 1,500, rising". Read out in a breath, where the list of every day ran past 200
 * characters of dates and raw numbers. */
export function seriesSummary(counts: number[], start: string, unit = "events"): string {
  if (!counts.length) return "no days";
  const n = counts.length;
  const avg = counts.reduce((a, b) => a + b, 0) / n;
  const lo = Math.min(...counts), hi = Math.max(...counts);
  const span = n === 1 ? `1 day, ${dayLabel(start, 0)}` : `${n} days, ${dayLabel(start, 0)} to ${dayLabel(start, n - 1)}`;
  const range = lo === hi ? `every day ${whole(lo)}` : `from ${whole(lo)} to ${whole(hi)}`;
  return `${span}: latest ${whole(counts[n - 1])} ${unit}, average ${whole(avg)} a day, ${range}${n >= 3 ? `, ${trendWord(counts)}` : ""}`;
}

/** Every day and its value, for those who ask for the whole list. */
export function seriesDays(counts: number[], start: string): string {
  return counts.map((c, i) => `${dayLabel(start, i)} ${whole(c)}`).join(", ");
}

/** The day an arrow key moves to in a chart of ``n`` days (``at`` undefined: none chosen yet,
 * so the first key lands on the latest day); undefined for a key that does not move. */
export function stepDay(key: string, at: number | null | undefined, n: number): number | undefined {
  if (n <= 0) return undefined;
  switch (key) {
    case "ArrowLeft": return Math.max(0, (at ?? n) - 1);
    case "ArrowRight": return at == null ? n - 1 : Math.min(n - 1, at + 1);
    case "Home": return 0;
    case "End": return n - 1;
    case "PageUp": return Math.max(0, (at ?? n - 1) - 7);
    case "PageDown": return Math.min(n - 1, (at ?? n - 1) + 7);
    default: return undefined;
  }
}
