/**
 * What an Ingest Processor pipeline's SPL2 does to an event's sourcetype, index and host: the
 * names it sets (`eval index = "netfw"`, `eval sourcetype = if(match(_raw, /ASA-/), "cisco:asa", sourcetype)`)
 * and whether a name can come from the event (`eval host = lower(device)`,
 * `rename vendor_type AS sourcetype`), so it cannot be known before data arrives.
 *
 * Only the string results count: patterns and values a condition compares against
 * (`match(...)`, `like(...)`, `== "x"`) are not names it sets.
 */

/** The metadata fields read: what an event is called, where it is indexed and which host it is from. */
export const METADATA_FIELDS = ["sourcetype", "index", "host"] as const;
export type MetadataField = (typeof METADATA_FIELDS)[number];

export interface FieldChange {
  /** The names it can set, in the order first seen. */
  to: string[];
  /** Some name it sets comes from the event. */
  fromEvent?: true;
  /** Some events keep the name they had (`if(..., "x", index)`). */
  keeps?: true;
}

/** Each metadata field the SPL2 sets, and to what. */
export type MetadataChanges = Partial<Record<MetadataField, FieldChange>>;

/** The most names kept for one field of one pipeline. */
export const MAX_TARGETS = 50;
const MAX_NAME = 200;

/**
 * The SPL2 without comments, split into commands at each `|` outside quotes and regular
 * expressions. Branch brackets are left in the text (`branch [| eval ...], [...]`).
 */
function commands(spl2: string): string[] {
  const out: string[] = [];
  let cur = "";
  let i = 0;
  // A "/" starts a regular expression where a value is expected (after "(", ",", "=", an operator or the start).
  const regexStart = () => /(^|[(,=!<>&|]|\b(?:AND|OR|NOT|IN|in|and|or|not))\s*$/.test(cur);
  while (i < spl2.length) {
    const ch = spl2[i];
    const next = spl2[i + 1];
    if (ch === "/" && next === "/") {
      while (i < spl2.length && spl2[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = spl2.indexOf("*/", i + 2);
      i = end < 0 ? spl2.length : end + 2;
      cur += " ";
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`" || (ch === "/" && regexStart())) {
      let j = i + 1;
      while (j < spl2.length && spl2[j] !== ch) j += spl2[j] === "\\" ? 2 : 1;
      cur += spl2.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === "|") {
      out.push(cur);
      cur = "";
      i++;
      continue;
    }
    cur += ch;
    i++;
  }
  out.push(cur);
  return out.map((c) => c.replace(/^[\s[(,]+/, "").replace(/[\s\];,]+$/, "")).filter(Boolean);
}

/** Split at commas outside quotes, regular expressions and brackets. */
function topLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch) j += text[j] === "\\" ? 2 : 1;
      i = j;
    } else if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    else if (ch === "," && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

// Calls whose arguments are conditions or inputs, not the name set (their string literals are patterns or values).
const PREDICATE = /\b(?:match|like|searchmatch|cidrmatch|in|mvfind|len|isnull|isnotnull)\s*\(/gi;
// Calls that make a name from their input: what they give is not known before data arrives.
const MAKES = /\b(?:replace|substr|lower|upper|trim|ltrim|rtrim|concat|mvindex|mvjoin|json_extract|spath|tostring|urldecode|split)\s*\(/gi;
// A comparison, either side a field, a number or a string: a condition, not a result.
const OPERAND = String.raw`(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[\w.:]+)`;
const COMPARISON = new RegExp(`${OPERAND}\\s*(?:==|!=|<=|>=|<|>|=)\\s*${OPERAND}`, "g");
const STRING = /"((?:[^"\\]|\\.)*)"/g;
// Words that leave the name unchanged or pick among literals.
const KEEPS = new Set(["if", "case", "coalesce", "true", "false", "null", "nullif", "validate", "and", "or", "not"]);

/** The text without the calls `calls` finds (arguments and all), each replaced with `by`. */
function withoutCalls(expr: string, calls: RegExp, by: string): string {
  let out = "";
  let i = 0;
  calls.lastIndex = 0;
  for (let m = calls.exec(expr); m; m = calls.exec(expr)) {
    if (m.index < i) continue;
    out += expr.slice(i, m.index) + by;
    let depth = 1;
    let j = m.index + m[0].length;
    let quote = "";
    while (j < expr.length && depth) {
      const ch = expr[j];
      if (quote) { if (ch === "\\") j++; else if (ch === quote) quote = ""; }
      else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "(") depth++;
      else if (ch === ")") depth--;
      j++;
    }
    i = j;
    calls.lastIndex = j;
  }
  return out + expr.slice(i);
}

const withoutPredicates = (expr: string) =>
  withoutCalls(withoutCalls(expr, PREDICATE, " "), MAKES, " made_from_event ").replace(COMPARISON, " ");

/** The names one `<field> = <expr>` assignment can set, and whether one comes from the event. */
function fromExpression(field: MetadataField, expr: string): { to: string[]; fromEvent: boolean; keeps: boolean } {
  // A string joined to something ("net_" + region) is only part of a name: it is made from the event.
  const values = withoutPredicates(expr)
    .replace(/"(?:[^"\\]|\\.)*"\s*[+.]|[+.]\s*"(?:[^"\\]|\\.)*"/g, " made_from_event ");
  const literals = [...values.matchAll(STRING)].map((m) => m[1].replace(/\\(.)/g, "$1").trim()).filter(Boolean);
  const rest = values.replace(STRING, " ").replace(/'(?:[^'\\]|\\.)*'/g, (q) => ` ${q.slice(1, -1)} `);
  const all = rest.match(/[A-Za-z_][\w.:]*/g) ?? [];
  const words = all.filter((w) => !KEEPS.has(w.toLowerCase()) && w.toLowerCase() !== field);
  const keeps = all.some((w) => w.toLowerCase() === field);
  return { to: literals, fromEvent: words.length > 0, keeps };
}

const FIELD = new Set<string>(METADATA_FIELDS);
const ASSIGN = /^\s*(['`]?)(sourcetype|index|host)\1\s*:?=(?!=)\s*([\s\S]+)$/i;
const RENAME = /\bas\s+(['"`]?)(sourcetype|index|host)\1\s*$/i;

/** What the SPL2 does to the sourcetype, index and host, or undefined when it sets none of them. */
export function metadataChanges(spl2: string | undefined): MetadataChanges | undefined {
  if (!spl2 || !/sourcetype|index|host/i.test(spl2)) return undefined;
  const found = new Map<MetadataField, { to: string[]; fromEvent: boolean; keeps: boolean }>();
  const of = (f: MetadataField) => found.get(f) ?? found.set(f, { to: [], fromEvent: false, keeps: false }).get(f)!;
  for (const cmd of commands(spl2)) {
    const head = /^(eval|rename)\s+/i.exec(cmd);
    if (!head) continue;
    const body = cmd.slice(head[0].length);
    for (const arg of topLevel(body)) {
      if (head[1].toLowerCase() === "rename") {
        const r = RENAME.exec(arg);
        if (r && FIELD.has(r[2].toLowerCase())) of(r[2].toLowerCase() as MetadataField).fromEvent = true;
        continue;
      }
      const m = ASSIGN.exec(arg);
      if (!m) continue;
      const field = m[2].toLowerCase() as MetadataField;
      const r = fromExpression(field, m[3]);
      const c = of(field);
      for (const name of r.to) {
        if (name.length <= MAX_NAME && !/[\n\r]/.test(name) && !c.to.includes(name) && c.to.length < MAX_TARGETS) c.to.push(name);
      }
      if (r.fromEvent) c.fromEvent = true;
      if (r.keeps) c.keeps = true;
    }
  }
  const out: MetadataChanges = {};
  for (const f of METADATA_FIELDS) {
    const c = found.get(f);
    if (c && (c.to.length || c.fromEvent)) out[f] = { to: c.to, ...(c.fromEvent ? { fromEvent: true as const } : {}), ...(c.keeps ? { keeps: true as const } : {}) };
  }
  return Object.keys(out).length ? out : undefined;
}
