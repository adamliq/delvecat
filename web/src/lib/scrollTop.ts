/** Whether going to a location should start at the top of the page: a link or redirect to
 * another page does (else the new page opens at the old one's scroll offset, its heading out
 * of sight); Back and Forward do not (the browser puts the page back where it was), nor does
 * a change of the query alone (a filter, a tab), which keeps the reader's place. */
export function startsAtTop(prevPath: string | undefined, path: string, navType: "POP" | "PUSH" | "REPLACE"): boolean {
  return prevPath !== undefined && prevPath !== path && navType !== "POP";
}
