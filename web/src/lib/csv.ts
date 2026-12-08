/**
 * One CSV value, quoted so names with commas survive. Text starting with = + - @ (or a
 * tab / carriage return) gets a leading apostrophe so spreadsheets show it instead of
 * running it as a formula: names and descriptions come from Splunk and annotations.
 */
export function csvCell(v: string | number | null | undefined | Uint8Array): string {
  if (v === undefined || v === null || v === "") return '""';
  if (typeof v === "number") return `"${v}"`;
  if (v instanceof Uint8Array) return '""';
  const s = FORMULA.test(v) ? `'${v}` : v;
  return `"${s.includes('"') ? s.replace(/"/g, '""') : s}"`;
}

const FORMULA = /^[=+\-@\t\r]/;
