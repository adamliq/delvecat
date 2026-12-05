/** The order of ``a.localeCompare(b)``, from one collator instead of one per comparison:
 * many times faster when sorting tens of thousands of names. */
export const inOrder = new Intl.Collator().compare;
