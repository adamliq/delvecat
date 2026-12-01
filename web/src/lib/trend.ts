/** Where each build sits along the time axis, 0 to 1 (the middle for one build, or for
 * builds all at one time; a build with no readable time keeps its place in order). */
export function trendPositions(history: { at: string }[]): number[] {
  const n = history.length;
  const t = history.map((h) => Date.parse(h.at));
  const ok = t.every(Number.isFinite);
  const lo = ok ? Math.min(...t) : 0;
  const span = ok ? Math.max(...t) - lo : 0;
  if (n === 1) return [0.5];
  return history.map((_, i) => (span > 0 ? (t[i] - lo) / span : i / (n - 1)));
}
