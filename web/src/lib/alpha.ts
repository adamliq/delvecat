/** Alphabetical order for the choices in filters: ignoring case and accents, with numbers
 * in number order ("app2" before "app10"). */
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export const alpha = (a: string, b: string): number => collator.compare(a, b);

/** Items in alphabetical order of their label (a copy; the input is left as it was). */
export function byLabel<T>(items: readonly T[], label: (item: T) => string): T[] {
  return [...items].sort((a, b) => alpha(label(a), label(b)));
}

/** "No owner", "(none)" and the like: kept after the named choices. */
const NOTHING = /^(?:no |none\b|\(none\)|\(no )/i;

/** [value, label] choices in alphabetical order of label, the "none of these" ones last. */
export function sortOptions(options: readonly [string, string][]): [string, string][] {
  return [...options].sort((a, b) => Number(NOTHING.test(a[1])) - Number(NOTHING.test(b[1])) || alpha(a[1], b[1]));
}
