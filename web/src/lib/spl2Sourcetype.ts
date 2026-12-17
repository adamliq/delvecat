/**
 * What an Ingest Processor pipeline's SPL2 does to the sourcetype: the names it sets
 * (`eval sourcetype = "cisco:asa"`, `eval sourcetype = if(match(_raw, /ASA-/), "cisco:asa", sourcetype)`)
 * and whether a name can come from the event (`eval sourcetype = "cisco:" + vendor`,
 * `rename vendor_type AS sourcetype`), so it cannot be known before data arrives.
 *
 * Only the string results count: patterns and values a condition compares against
 * (`match(...)`, `like(...)`, `== "x"`) are not names it sets.
 */

export interface SourcetypeChanges {
  /** The sourcetype names it can set, in the order first seen. */
  to: string[];
  /** Some name it sets comes from the event. */
  fromEvent?: true;
}

/** The most names kept for one pipeline. */
export const MAX_SOURCETYPE_TARGETS = 50;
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
const KEEPS = new Set(["if", "case", "coalesce", "sourcetype", "true", "false", "null", "nullif", "validate", "and", "or", "not"]);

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

/** The names one `sourcetype = <expr>` assignment can set, and whether one comes from the event. */
function fromExpression(expr: string): { to: string[]; fromEvent: boolean } {
  const values = withoutPredicates(expr);
  const literals = [...values.matchAll(STRING)].map((m) => m[1].replace(/\\(.)/g, "$1").trim()).filter(Boolean);
  const rest = values.replace(STRING, " ").replace(/'(?:[^'\\]|\\.)*'/g, (q) => ` ${q.slice(1, -1)} `);
  const words = (rest.match(/[A-Za-z_][\w.:]*/g) ?? []).filter((w) => !KEEPS.has(w.toLowerCase()));
  // Joined with a field ("cisco:" + vendor): the literal is only part of the name.
  const joined = /\+|\.\s*[A-Za-z_'"]|\bconcat\s*\(/i.test(rest) && words.length > 0;
  return { to: joined ? [] : literals, fromEvent: words.length > 0 };
}

/** What the SPL2 does to the sourcetype, or undefined when it does not change it. */
export function sourcetypeChanges(spl2: string | undefined): SourcetypeChanges | undefined {
  if (!spl2 || !/sourcetype/i.test(spl2)) return undefined;
  const to: string[] = [];
  let fromEvent = false;
  const add = (name: string) => {
    if (name.length <= MAX_NAME && !/[\n\r]/.test(name) && !to.includes(name) && to.length < MAX_SOURCETYPE_TARGETS) to.push(name);
  };
  for (const cmd of commands(spl2)) {
    const head = /^(eval|rename)\s+/i.exec(cmd);
    if (!head) continue;
    const body = cmd.slice(head[0].length);
    for (const arg of topLevel(body)) {
      if (head[1].toLowerCase() === "rename") {
        if (/\bas\s+(['"`]?)sourcetype\1\s*$/i.test(arg)) fromEvent = true;
        continue;
      }
      const m = /^\s*(['`]?)sourcetype\1\s*:?=(?!=)\s*([\s\S]+)$/i.exec(arg);
      if (!m) continue;
      const r = fromExpression(m[2]);
      r.to.forEach(add);
      if (r.fromEvent) fromEvent = true;
    }
  }
  if (!to.length && !fromEvent) return undefined;
  return { to, ...(fromEvent ? { fromEvent: true as const } : {}) };
}
