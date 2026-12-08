/** The order of ``a.localeCompare(b)``, from one collator instead of one per comparison:
 * many times faster when sorting tens of thousands of names. */
export const inOrder = new Intl.Collator().compare;

/** ``list`` (a copy) in ``inOrder`` order of ``key``, ties kept in their order: the distinct
 * keys are put in order once and items sorted by that position, so 160,000 items with tens
 * of thousands of names compare numbers, not names, at each step. */
export function sortedBy<T>(list: readonly T[], key: (x: T) => string): T[] {
  const rank = new Map<string, number>();
  const keys = list.map(key);
  for (const k of keys) rank.set(k, 0);
  let n = 0, prev: string | undefined;
  for (const k of [...rank.keys()].sort(inOrder)) {
    if (prev !== undefined && inOrder(prev, k) !== 0) n++;
    rank.set(k, n);
    prev = k;
  }
  const order = keys.map((k, i) => ({ r: rank.get(k)!, i }));
  order.sort((a, b) => a.r - b.r || a.i - b.i);
  return order.map((o) => list[o.i]);
}
