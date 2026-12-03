import { tokenize } from "./sqlEditor";

/**
 * The query with one unknown name replaced by a suggestion ("Did you mean …?"): the
 * occurrence at the reported line and column (1-based) when one starts there, otherwise the
 * first one that is a bare word: never inside a string, a "quoted name" or a comment.
 * Unchanged when there is none.
 */
export function replaceName(sql: string, name: string, suggestion: string, line?: number, column?: number): string {
  const lower = name.toLowerCase();
  const words: number[] = [];
  let at = 0;
  for (const t of tokenize(sql)) {
    // Bare words only: tokens of kind string, comment or a quoted column are left alone.
    if (/^[A-Za-z_]/.test(t.text) && t.kind !== "string" && t.kind !== "comment" && t.text.toLowerCase() === lower) words.push(at);
    at += t.text.length;
  }
  if (!words.length) return sql;
  let pick = words[0];
  if (line !== undefined && column !== undefined) {
    const lines = sql.split("\n");
    const offset = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0) + column - 1;
    if (words.includes(offset)) pick = offset;
  }
  return sql.slice(0, pick) + suggestion + sql.slice(pick + name.length);
}
