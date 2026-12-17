/**
 * What an Ingest Processor pipeline's SPL2 does to an event's sourcetype, index and host: the
 * names it sets (`eval index = "netfw"`, `eval sourcetype = if(match(_raw, /ASA-/), "cisco:asa", sourcetype)`)
 * and whether a name can come from the event (`eval host = lower(device)`,
 * `rename vendor_type AS sourcetype`), so it cannot be known before data arrives.
 *
 * Only what an assignment can give counts: the results of `if`, `case`, `coalesce` and
 * `nullif`, never their conditions, so a pattern or value a condition compares against is
 * not taken for a name. Everything is read in one pass or close to it: no pattern here can
 * take more than linear time on long text.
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
// How deep if/case/coalesce may nest before the rest is taken to come from the event.
const MAX_DEPTH = 32;
// A name with a control, zero-width or direction-changing character is not kept (it can pass for another).
const UNSAFE_NAME = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

const isSpace = (ch: string) => ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
const VALUE_BEFORE = new Set(["(", ",", "=", "!", "<", ">", "&", "|", "[", ""]);
const WORD_BEFORE = new Set(["and", "or", "not", "in", "like", "return"]);

/** Whether a "/" at `i` starts a regular expression: a value is expected there. */
function regexAt(text: string, i: number): boolean {
  let j = i - 1;
  while (j >= 0 && isSpace(text[j])) j--;
  if (j < 0) return true;
  if (VALUE_BEFORE.has(text[j])) return true;
  // A keyword just before it (AND, OR, NOT, IN, LIKE): at most 6 letters, so this stays cheap.
  let k = j;
  while (k >= 0 && j - k < 7 && /[A-Za-z]/.test(text[k])) k--;
  return j - k > 0 && j - k < 7 && (k < 0 || !/\w/.test(text[k])) && WORD_BEFORE.has(text.slice(k + 1, j + 1).toLowerCase());
}

/** The index just past the quoted text or regular expression starting at `i` (ends at the line for a regex). */
function pastLiteral(text: string, i: number): number {
  const q = text[i];
  let j = i + 1;
  while (j < text.length && text[j] !== q && !(q === "/" && text[j] === "\n")) j += text[j] === "\\" ? 2 : 1;
  return Math.min(j + 1, text.length);
}

const opensLiteral = (text: string, i: number) => {
  const ch = text[i];
  return ch === '"' || ch === "'" || ch === "`" || (ch === "/" && text[i + 1] !== "/" && text[i + 1] !== "*" && regexAt(text, i));
};

/**
 * The SPL2 without comments, split into commands at each `|` outside quotes and regular
 * expressions. Branch brackets are left in the text (`branch [| eval ...], [...]`).
 */
function commands(spl2: string): string[] {
  const out: string[] = [];
  let cur: string[] = [];
  let start = 0;
  let i = 0;
  // Pieces of text are gathered by slicing, not character by character.
  const take = (to: number) => { if (to > start) cur.push(spl2.slice(start, to)); };
  while (i < spl2.length) {
    const ch = spl2[i];
    if (ch === "/" && spl2[i + 1] === "/") {
      take(i);
      while (i < spl2.length && spl2[i] !== "\n") i++;
      start = i;
      continue;
    }
    if (ch === "/" && spl2[i + 1] === "*") {
      take(i);
      const end = spl2.indexOf("*/", i + 2);
      i = end < 0 ? spl2.length : end + 2;
      cur.push(" ");
      start = i;
      continue;
    }
    if (opensLiteral(spl2, i)) {
      i = pastLiteral(spl2, i);
      continue;
    }
    if (ch === "|") {
      take(i);
      out.push(cur.join(""));
      cur = [];
      start = ++i;
      continue;
    }
    i++;
  }
  take(spl2.length);
  out.push(cur.join(""));
  return out.map(trimCommand).filter(Boolean);
}

/** Without the brackets, commas, semicolons and spaces around it (a branch's `[` and `]`, a function's `{` and `}`). */
function trimCommand(c: string): string {
  let a = 0;
  let b = c.length;
  while (a < b && (isSpace(c[a]) || c[a] === "[" || c[a] === "(" || c[a] === "," || c[a] === "{")) a++;
  while (b > a && (isSpace(c[b - 1]) || c[b - 1] === "]" || c[b - 1] === ";" || c[b - 1] === "," || c[b - 1] === "}")) b--;
  return c.slice(a, b);
}

/** Split at commas outside quotes, regular expressions and brackets. */
function topLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (opensLiteral(text, i)) {
      i = pastLiteral(text, i) - 1;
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

/** The index of the bracket that closes the one at `open`, or -1. */
function closing(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (opensLiteral(text, i)) i = pastLiteral(text, i) - 1;
    else if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return i;
  }
  return -1;
}

const STRING_ONLY = /^"((?:[^"\\]|\\.)*)"$/s;
const CALL = /^([A-Za-z_]\w*)\s*\(/;

interface Found { to: string[]; fromEvent: boolean; keeps: boolean }

/**
 * What one expression assigned to `field` can give: a name in quotes, the field itself (the
 * event keeps its name), null (no name), or the results of if/case/coalesce/nullif. Anything
 * else (another field, a function, a joined string) comes from the event.
 */
function analyse(field: MetadataField, expr: string, found: Found, depth = 0): void {
  let e = expr.trim();
  // Brackets around the whole of it: (expr).
  for (let n = 0; e.startsWith("(") && n < MAX_DEPTH && closing(e, 0) === e.length - 1; n++) e = e.slice(1, -1).trim();
  if (!e) return;
  const s = STRING_ONLY.exec(e);
  if (s) {
    const name = s[1].replace(/\\(.)/g, "$1").trim();
    if (name && name.length <= MAX_NAME && !UNSAFE_NAME.test(name) && !found.to.includes(name) && found.to.length < MAX_TARGETS) found.to.push(name);
    return;
  }
  const bare = e.replace(/^(['`])(.*)\1$/s, "$2").toLowerCase();
  if (bare === field) { found.keeps = true; return; }
  if (/^null\s*\(\s*\)$/i.test(e)) return;
  const call = CALL.exec(e);
  if (call && depth < MAX_DEPTH && closing(e, call[0].length - 1) === e.length - 1) {
    const fn = call[1].toLowerCase();
    const args = topLevel(e.slice(call[0].length, -1));
    let results: string[] | undefined;
    if (fn === "if") results = args.length === 3 ? args.slice(1) : undefined;
    else if (fn === "case") results = args.length % 2 === 0 ? args.filter((_, i) => i % 2 === 1) : undefined;
    else if (fn === "coalesce") results = args;
    else if (fn === "nullif") results = args.slice(0, 1);
    if (results) {
      for (const r of results) analyse(field, r, found, depth + 1);
      return;
    }
  }
  found.fromEvent = true;
}

const FIELD = new Set<string>(METADATA_FIELDS);
const ASSIGN = /^\s*(['`]?)(sourcetype|index|host)\1\s*:?=(?!=)/i;
const AS_FIELD = /\sas\s+(['"`]?)(sourcetype|index|host)\1$/i;
const trimEnd = (t: string) => { let b = t.length; while (b > 0 && isSpace(t[b - 1])) b--; return t.slice(0, b); };

/** What the SPL2 does to the sourcetype, index and host, or undefined when it sets none of them. */
export function metadataChanges(spl2: string | undefined): MetadataChanges | undefined {
  if (!spl2 || !/sourcetype|index|host/i.test(spl2)) return undefined;
  const found = new Map<MetadataField, Found>();
  const of = (f: MetadataField) => found.get(f) ?? found.set(f, { to: [], fromEvent: false, keeps: false }).get(f)!;
  for (const cmd of commands(spl2)) {
    const head = /^(eval|rename|select)\s+/i.exec(cmd);
    if (!head) continue;
    const kind = head[1].toLowerCase();
    for (const arg of topLevel(cmd.slice(head[0].length))) {
      if (kind === "eval") {
        const m = ASSIGN.exec(arg);
        if (m) analyse(m[2].toLowerCase() as MetadataField, arg.slice(m[0].length), of(m[2].toLowerCase() as MetadataField));
        continue;
      }
      // rename x AS index: the value of another field. select <expr> AS index: what the expression gives.
      // Only the end is tested: a pattern run over long text from every place would be slow.
      const end = trimEnd(arg);
      const tail = end.slice(-40);
      const as = AS_FIELD.exec(tail);
      if (!as || !FIELD.has(as[2].toLowerCase())) continue;
      const f = as[2].toLowerCase() as MetadataField;
      if (kind === "rename") of(f).fromEvent = true;
      else analyse(f, end.slice(0, end.length - tail.length + as.index), of(f));
    }
  }
  const out: MetadataChanges = {};
  for (const f of METADATA_FIELDS) {
    const c = found.get(f);
    if (c && (c.to.length || c.fromEvent)) out[f] = { to: c.to, ...(c.fromEvent ? { fromEvent: true as const } : {}), ...(c.keeps ? { keeps: true as const } : {}) };
  }
  return Object.keys(out).length ? out : undefined;
}
