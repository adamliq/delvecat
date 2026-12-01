/** A link from the catalog's content (annotations, Splunkbase, domains), only when it is a
 * web address: a catalog from a file or another stack is not trusted to hold only those,
 * and other schemes (data:, javascript:, file:) must not become clickable. */
export function safeHref(url: unknown): string | undefined {
  return typeof url === "string" && /^https?:\/\/[^\s]+$/i.test(url.trim()) ? url.trim() : undefined;
}
