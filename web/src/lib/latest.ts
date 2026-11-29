/**
 * For work that can overlap (loading a catalog, running a query): only the one started last
 * may show its result. ``start()`` begins one and returns whether it is still the latest;
 * any started after it makes it stale, and its result is dropped.
 */
export function latest(): () => () => boolean {
  let last = 0;
  return () => {
    const mine = ++last;
    return () => mine === last;
  };
}
