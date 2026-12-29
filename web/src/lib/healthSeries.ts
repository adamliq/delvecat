/**
 * Small health helpers the first screens need (Home, the object page), kept out of
 * healthView.ts so the advice chunk (checks, remedies, findings) is not loaded with them.
 */
import type { Entity } from "../generated/catalog";
import type { DailySeries } from "./health";

/** Skipped or failed scheduled runs per day. */
export function problemSeries(e: Entity): DailySeries | null {
  const d = (e.usage?.scheduler as { daily?: { start: string; problems: number[] } } | undefined)?.daily;
  return d && Array.isArray(d.problems) && d.problems.length > 1 ? { start: d.start, counts: d.problems } : null;
}

/** Times an alert fired per day. */
export function alertSeries(e: Entity): DailySeries | null {
  const d = e.usage?.alertDaily;
  return d && Array.isArray(d.counts) && d.counts.length > 1 ? { start: d.start, counts: d.counts } : null;
}

/** Calendar days from an ISO time to now in the reader's time zone: 0 the same day, 1 the
 * day before (however few hours ago), negative for a later day; NaN for no time. */
export function daysAgo(iso: string, now: Date = new Date()): number {
  const day = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  // Rounded: a day with a change to or from summer time is 23 or 25 hours long.
  return Math.round((day(now) - day(new Date(iso))) / 86400000);
}
