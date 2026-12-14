/**
 * Regular expressions run without backtracking: a Pike machine over the parsed pattern, which
 * takes time linear in the length of the text (times the size of the pattern), so no pattern
 * from a catalog can freeze the page. JavaScript's RegExp backtracks: `^(a+)+$` on thirty
 * characters takes seconds.
 *
 * Two dialects:
 * - `posix`: the patterns the build converts rsyslog's POSIX regexes to (rsyslog.py
 *   regex_to_python), matched as glibc does in the C locale rsyslog runs in: on the text's
 *   UTF-8 bytes (`.` takes one byte, `ü` is two), case folded for ASCII letters only; the
 *   leftmost match, and of those the longest; `.` matches a newline; `$` only at the end.
 * - `perl`: a Splunk host_regex (PCRE), matched as Python's re (the build's check) and PCRE
 *   do: the leftmost match, the first alternative that matches; `.` not a newline.
 *
 * `compileRegex` gives null for a pattern that is not valid, or that uses what this does not
 * run: a back reference, an inline flag other than a leading (?i), a look-behind of no fixed
 * length, a POSIX class in brackets ([[:alpha:]], read differently by PCRE and Python), a
 * Unicode property, more than 200 groups and the like. `\d`, `\w`, `\s` and `\b` are ASCII.
 *
 * The work is bounded: building a pattern counts each state and each copy of a repeat, and a
 * search spends a budget (a step of one thread counts one, copying its captures more), past
 * which it says it cannot tell.
 */

export type RegexDialect = "posix" | "perl";

/** Characters a step takes: sorted, merged ranges [lo, hi, lo, hi, ...], or their complement. */
interface CharTest { neg: boolean; r: number[] }

type Node =
  | { k: "char"; t: CharTest }
  // bytes: a character of more than one byte (posix); a quantifier after it takes its last byte
  | { k: "seq"; items: Node[]; bytes?: boolean }
  | { k: "alt"; items: Node[] }
  | { k: "group"; node: Node; index: number | null }
  | { k: "rep"; node: Node; min: number; max: number; lazy: boolean }
  | { k: "assert"; kind: AssertKind }
  | { k: "look"; node: Node; behind: boolean; neg: boolean };

type AssertKind = "bol" | "eol" | "eolnl" | "end" | "wordb" | "nwordb";

// LOOP: the head of an unbounded repeat, a SPLIT whose way out is `exit`.
const CHAR = 0, SPLIT = 1, SAVE = 2, ASSERT = 3, LOOK = 4, MATCH = 5, LOOP = 6;

/** The states of one compiled pattern (or of a look-around's body). */
interface Program {
  /** Tells programs apart (a look-around's body is one of its own). */
  id: number;
  /** Case folding when it runs: none, ASCII letters only (posix), or Unicode (perl). */
  fold: Fold;
  op: number[];
  /** CHAR: index into tests; SPLIT: preferred next; SAVE: slot; ASSERT: kind; LOOK: index into looks. */
  a: (number | AssertKind)[];
  /** The next state (SPLIT: the other one). */
  b: number[];
  /** LOOP: the state after the repeat. */
  exit: number[];
  tests: CharTest[];
  looks: { prog: Program; behind: boolean; neg: boolean; minLen: number; maxLen: number }[];
  start: number;
}

export interface CompiledRegex {
  readonly dialect: RegexDialect;
  /** Capturing groups. */
  readonly groups: number;
  readonly ignoreCase: boolean;
  /** Groups inside a look-around (they capture nothing here; PCRE and Python capture). */
  readonly lookGroups: ReadonlySet<number>;
  /** Groups inside a repeat that can run more than once: glibc may pick another round's
   * text for them than this does, so what they take is approximate. */
  readonly repeatedGroups: ReadonlySet<number>;
  /** @internal */
  readonly prog: Program;
}

export interface RegexMatch {
  /** Where the match starts and ends (UTF-16 offsets into the text). */
  index: number;
  end: number;
  /** The whole match, then each group (undefined when it took no part). */
  groups: (string | undefined)[];
  /** Where each of those starts and ends (-1 when it took no part). */
  spans: [number, number][];
}

/** The most states one pattern may have (a{1000} has a thousand). */
const MAX_STATES = 20_000;
/** The most nodes building one pattern may write out (each copy of a repeat counts, even an
 * empty one: (?:(?:){1000}){1000} has none but a million copies). */
const MAX_BUILD = 200_000;
/** The most capturing groups a pattern may have (each step of a thread copies them). */
const MAX_GROUPS = 200;
/** States the cache of compiled patterns holds at most. */
const MAX_CACHED_STATES = 400_000;
/** Work allowed for one search by default: a step of one thread counts one. */
export const DEFAULT_BUDGET = 2_000_000;
const MAX_NESTING = 100;

/** Work left for searches that share it (one message through a file's rules, say). */
export interface RegexBudget { left: number }

/** A budget to share between searches. */
export const regexBudget = (steps = DEFAULT_BUDGET): RegexBudget => ({ left: steps });

type Fold = 0 | 1 | 2;
const NO_FOLD = 0, ASCII_FOLD = 1, UNICODE_FOLD = 2;

class Unsupported extends Error {}

const ASCII_WORD = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const DIGIT: number[] = [48, 57];
const WORD: number[] = [48, 57, 65, 90, 95, 95, 97, 122];
const SPACE: number[] = [9, 13, 32, 32];
const NEWLINE = 10;
const MAX_CP = 0x10ffff;

function merge(r: number[]): number[] {
  const pairs: [number, number][] = [];
  for (let i = 0; i < r.length; i += 2) pairs.push([r[i], r[i + 1]]);
  pairs.sort((x, y) => x[0] - y[0]);
  const out: number[] = [];
  for (const [lo, hi] of pairs) {
    if (out.length && lo <= out[out.length - 1] + 1) out[out.length - 1] = Math.max(out[out.length - 1], hi);
    else out.push(lo, hi);
  }
  return out;
}

function complement(r: number[]): number[] {
  const m = merge(r);
  const out: number[] = [];
  let next = 0;
  for (let i = 0; i < m.length; i += 2) {
    if (m[i] > next) out.push(next, m[i] - 1);
    next = m[i + 1] + 1;
  }
  if (next <= MAX_CP) out.push(next, MAX_CP);
  return out;
}

function inRanges(r: number[], c: number): boolean {
  let lo = 0, hi = r.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (c < r[2 * mid]) hi = mid - 1;
    else if (c > r[2 * mid + 1]) lo = mid + 1;
    else return true;
  }
  return false;
}

const variants = new Map<number, number[]>();

/** The other cases of a character (simple case mappings only). */
function caseVariants(c: number): number[] {
  const hit = variants.get(c);
  if (hit) return hit;
  const s = String.fromCodePoint(c);
  const out: number[] = [];
  for (const v of [s.toLowerCase(), s.toUpperCase()]) {
    const cp = v.codePointAt(0);
    if (cp !== undefined && cp !== c && v.length === String.fromCodePoint(cp).length && !out.includes(cp)) out.push(cp);
  }
  if (variants.size > 10_000) variants.clear();
  variants.set(c, out);
  return out;
}

/** Whether a test takes a character, its case folded as the program says. */
function takes(t: CharTest, c: number, fold: Fold): boolean {
  let hit = inRanges(t.r, c);
  if (!hit && fold === ASCII_FOLD) {
    if (c >= 65 && c <= 90) hit = inRanges(t.r, c + 32);
    else if (c >= 97 && c <= 122) hit = inRanges(t.r, c - 32);
  } else if (!hit && fold === UNICODE_FOLD) {
    for (const v of caseVariants(c)) if (inRanges(t.r, v)) { hit = true; break; }
  }
  return hit !== t.neg;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** A code point's UTF-8 bytes (a lone surrogate as U+FFFD, as TextEncoder writes it). */
const utf8 = (cp: number): number[] => [...encoder.encode(String.fromCodePoint(cp))];

// --- reading a pattern -----------------------------------------------------------------------

class Parser {
  i = 0;
  groups = 0;
  ignoreCase = false;
  depth = 0;
  readonly lookGroups = new Set<number>();
  private looks = 0;
  private readonly s: string;
  private readonly dialect: RegexDialect;
  /** posix: rsyslog matches bytes (the C locale), so a character above ASCII is its bytes. */
  private readonly bytes: boolean;
  constructor(s: string, dialect: RegexDialect) {
    this.s = s;
    this.dialect = dialect;
    this.bytes = dialect === "posix";
  }

  parse(): Node {
    // A leading (?i) (PCRE and Python): the whole pattern ignores case.
    while (this.s.startsWith("(?i)", this.i)) { this.ignoreCase = true; this.i += 4; }
    const n = this.alt();
    if (this.i < this.s.length) throw new SyntaxError("unmatched )");
    return n;
  }

  private alt(): Node {
    if (++this.depth > MAX_NESTING) throw new Unsupported();
    const items = [this.seq()];
    while (this.s[this.i] === "|") { this.i++; items.push(this.seq()); }
    this.depth--;
    return items.length === 1 ? items[0] : { k: "alt", items };
  }

  private seq(): Node {
    const items: Node[] = [];
    while (this.i < this.s.length && this.s[this.i] !== "|" && this.s[this.i] !== ")") {
      let atom = this.atom();
      if (atom.k === "seq" && atom.bytes) {
        // glibc reads the pattern byte by byte: a quantifier repeats the last byte only
        items.push(...atom.items.slice(0, -1));
        atom = atom.items[atom.items.length - 1];
      }
      for (;;) {
        const q = this.quantifier();
        if (!q) break;
        if (atom.k === "assert" || atom.k === "look") throw new Unsupported();
        atom = { k: "rep", node: atom, ...q };
      }
      items.push(atom);
    }
    return items.length === 1 ? items[0] : { k: "seq", items };
  }

  /** {n}, {n,} or {n,m} at i, without moving; null when the text there is not one. */
  private braces(): { min: number; max: number; len: number } | null {
    const m = /^\{(\d+)(,(\d*))?\}/.exec(this.s.slice(this.i, this.i + 24));
    if (!m) return null;
    const min = Number(m[1]);
    const max = m[2] === undefined ? min : m[3] === "" ? Infinity : Number(m[3]);
    return { min, max, len: m[0].length };
  }

  private quantifier(): { min: number; max: number; lazy: boolean } | null {
    const c = this.s[this.i];
    let min: number, max: number;
    if (c === "*") { min = 0; max = Infinity; this.i++; }
    else if (c === "+") { min = 1; max = Infinity; this.i++; }
    else if (c === "?") { min = 0; max = 1; this.i++; }
    else if (c === "{") {
      const b = this.braces();
      if (!b) return null; // a literal {
      if (b.max < b.min) throw new SyntaxError("bad range");
      if (b.min > 1000 || (b.max !== Infinity && b.max > 1000)) throw new Unsupported();
      min = b.min; max = b.max; this.i += b.len;
    } else return null;
    let lazy = false;
    if (this.s[this.i] === "?") { lazy = true; this.i++; }
    else if (this.s[this.i] === "+") throw new Unsupported(); // possessive (PCRE only)
    return { min, max, lazy };
  }

  private atom(): Node {
    const s = this.s;
    const c = s[this.i];
    if (c === "(") return this.group();
    if (c === "[") return this.bracket();
    if (c === "*" || c === "+" || c === "?") throw new SyntaxError("nothing to repeat");
    if (c === "{" && this.braces()) throw new SyntaxError("nothing to repeat");
    this.i++;
    if (c === ".") return { k: "char", t: this.dialect === "posix" ? { neg: true, r: [] } : { neg: true, r: [NEWLINE, NEWLINE] } };
    if (c === "^") return { k: "assert", kind: "bol" };
    if (c === "$") return { k: "assert", kind: this.dialect === "posix" ? "eol" : "eolnl" };
    if (c === "\\") return this.escape();
    const cp = s.codePointAt(this.i - 1)!;
    if (cp > 0xffff) this.i++;
    return this.literal(cp);
  }

  private literal(cp: number): Node {
    if (this.bytes && cp >= 0x80) return { k: "seq", items: utf8(cp).map((b) => ({ k: "char", t: { neg: false, r: [b, b] } })), bytes: true };
    return { k: "char", t: { neg: false, r: [cp, cp] } };
  }

  private group(): Node {
    const s = this.s;
    this.i++;
    let index: number | null = null;
    let look: { behind: boolean; neg: boolean } | null = null;
    if (s[this.i] === "?") {
      const rest = s.slice(this.i, this.i + 4);
      if (rest.startsWith("?:")) this.i += 2;
      else if (rest.startsWith("?=")) { look = { behind: false, neg: false }; this.i += 2; }
      else if (rest.startsWith("?!")) { look = { behind: false, neg: true }; this.i += 2; }
      else if (rest.startsWith("?<=")) { look = { behind: true, neg: false }; this.i += 3; }
      else if (rest.startsWith("?<!")) { look = { behind: true, neg: true }; this.i += 3; }
      else {
        const named = /^\?(?:P?<([A-Za-z_][A-Za-z0-9_]*)>|'([A-Za-z_][A-Za-z0-9_]*)')/.exec(s.slice(this.i, this.i + 80));
        if (!named) throw new Unsupported(); // inline flags, (?P=name), comments, atomic groups
        this.i += named[0].length;
        index = ++this.groups;
      }
    } else index = ++this.groups;
    if (index !== null && this.looks > 0) this.lookGroups.add(index);
    if (look) this.looks++;
    const node = this.alt();
    if (look) this.looks--;
    if (s[this.i] !== ")") throw new SyntaxError("missing )");
    this.i++;
    if (look) return { k: "look", node, ...look };
    return { k: "group", node, index };
  }

  /** A class escape (\d \w \s and their negations) as ranges, or null. */
  private classEscape(c: string): number[] | null {
    switch (c) {
      case "d": return DIGIT;
      case "D": return complement(DIGIT);
      case "w": return WORD;
      case "W": return complement(WORD);
      case "s": return SPACE;
      case "S": return complement(SPACE);
      default: return null;
    }
  }

  /** A character escape at i (after the backslash) as a code point; throws for one this does not take. */
  private charEscape(inClass: boolean): number {
    const s = this.s;
    const c = s[this.i++];
    if (c === undefined) throw new SyntaxError("trailing backslash");
    switch (c) {
      case "n": return 10;
      case "t": return 9;
      case "r": return 13;
      case "f": return 12;
      case "v": return 11;
      case "0": if (/[0-9]/.test(s[this.i] ?? "")) throw new Unsupported(); return 0; // \012: octal in PCRE and Python
      case "b": if (inClass) return 8; break;
      case "x": {
        const m = /^[0-9A-Fa-f]{2}/.exec(s.slice(this.i, this.i + 2));
        if (!m) throw new Unsupported();
        this.i += 2;
        return parseInt(m[0], 16);
      }
      case "u": {
        const m = /^[0-9A-Fa-f]{4}/.exec(s.slice(this.i, this.i + 4));
        if (!m) throw new Unsupported();
        this.i += 4;
        return parseInt(m[0], 16);
      }
    }
    if (/[A-Za-z0-9]/.test(c)) throw new Unsupported(); // back references, \p{...}, \Q, \K and the like
    const cp = s.codePointAt(this.i - 1)!;
    if (cp > 0xffff) this.i++;
    return cp;
  }

  private escape(): Node {
    const c = this.s[this.i];
    const ranges = c === undefined ? null : this.classEscape(c);
    if (ranges) { this.i++; return { k: "char", t: { neg: false, r: ranges } }; }
    if (c === "b") { this.i++; return { k: "assert", kind: "wordb" }; }
    if (c === "B") { this.i++; return { k: "assert", kind: "nwordb" }; }
    if (this.dialect === "perl" && c === "A") { this.i++; return { k: "assert", kind: "bol" }; }
    if (this.dialect === "perl" && c === "z") { this.i++; return { k: "assert", kind: "end" }; }
    if (this.dialect === "perl" && c === "Z") { this.i++; return { k: "assert", kind: "eolnl" }; }
    return this.literal(this.charEscape(false));
  }

  private bracket(): Node {
    const s = this.s;
    this.i++;
    let neg = false;
    if (s[this.i] === "^") { neg = true; this.i++; }
    const r: number[] = [];
    let first = true;
    for (;;) {
      if (this.i >= s.length) throw new SyntaxError("missing ]");
      let c = s[this.i];
      if (c === "]" && !first) { this.i++; break; }
      first = false;
      if (c === "[" && /[:=.]/.test(s[this.i + 1] ?? "")) throw new Unsupported(); // POSIX classes: PCRE and Python differ
      let lo: number;
      if (c === "\\") {
        this.i++;
        const cls = this.classEscape(s[this.i] ?? "");
        if (cls) {
          this.i++;
          if (s[this.i] === "-" && s[this.i + 1] !== "]") throw new Unsupported();
          r.push(...cls);
          continue;
        }
        lo = this.charEscape(true);
      } else {
        lo = s.codePointAt(this.i)!;
        this.i += lo > 0xffff ? 2 : 1;
      }
      c = s[this.i];
      if (c === "-" && s[this.i + 1] !== undefined && s[this.i + 1] !== "]") {
        this.i++;
        let hi: number;
        if (s[this.i] === "\\") {
          this.i++;
          if (this.classEscape(s[this.i] ?? "")) throw new Unsupported();
          hi = this.charEscape(true);
        } else {
          if (s[this.i] === "[" && /[:=.]/.test(s[this.i + 1] ?? "")) throw new Unsupported();
          hi = s.codePointAt(this.i)!;
          this.i += hi > 0xffff ? 2 : 1;
        }
        if (hi < lo) throw new SyntaxError("bad range");
        this.member(r, lo, hi);
      } else this.member(r, lo, lo);
    }
    return { k: "char", t: { neg, r: merge(r) } };
  }

  /** Add lo-hi to a bracket. In posix, a character above ASCII is its bytes, each one a member
   * of its own, and a range ends at the last byte of its first end and the first byte of the
   * other (glibc in the C locale reads [à-ü] as C3, A0-C3, BC). */
  private member(r: number[], lo: number, hi: number) {
    if (!this.bytes || hi < 0x80) { r.push(lo, hi); return; }
    const a = utf8(lo), b = utf8(hi);
    if (lo === hi) { for (const x of a) r.push(x, x); return; }
    const from = a[a.length - 1], to = b[0];
    if (to < from) throw new Unsupported(); // glibc refuses it; the build would have said so
    for (const x of a.slice(0, -1)) r.push(x, x);
    r.push(from, to);
    for (const x of b.slice(1)) r.push(x, x);
  }
}

// --- states ----------------------------------------------------------------------------------

/** The shortest and longest text a node can match (Infinity: no limit). */
function lengths(n: Node): [number, number] {
  switch (n.k) {
    case "char": return [1, 1];
    case "assert": case "look": return [0, 0];
    case "group": return lengths(n.node);
    case "seq": return n.items.reduce<[number, number]>((acc, x) => { const [a, b] = lengths(x); return [acc[0] + a, acc[1] + b]; }, [0, 0]);
    case "alt": {
      const all = n.items.map(lengths);
      return [Math.min(...all.map((x) => x[0])), Math.max(...all.map((x) => x[1]))];
    }
    case "rep": {
      const [a, b] = lengths(n.node);
      return [a * n.min, n.max === Infinity ? (b === 0 ? 0 : Infinity) : b * n.max];
    }
  }
}

let programs = 0;

/** What building a pattern may still use. */
interface BuildBudget { states: number; built: number }

class Builder {
  readonly p: Program;
  private readonly budget: BuildBudget;
  /** Each character test once in a program, however often a repeat copies it. */
  private readonly testIndex = new Map<CharTest, number>();
  constructor(fold: Fold, budget: BuildBudget) {
    this.p = { id: ++programs, fold, op: [], a: [], b: [], exit: [], tests: [], looks: [], start: 0 };
    this.budget = budget;
  }

  private charge() {
    if (--this.budget.built < 0) throw new Unsupported();
  }

  private state(op: number, a: number | AssertKind, b: number): number {
    if (--this.budget.states < 0) throw new Unsupported();
    this.p.op.push(op);
    this.p.a.push(a);
    this.p.b.push(b);
    this.p.exit.push(-1);
    return this.p.op.length - 1;
  }

  program(n: Node, withGroups: boolean): Program {
    const accept = this.state(MATCH, 0, -1);
    const body = this.build(n, accept, withGroups);
    this.p.start = withGroups ? this.state(SAVE, 0, body) : body;
    return this.p;
  }

  private build(n: Node, next: number, groups: boolean): number {
    this.charge();
    switch (n.k) {
      case "char": {
        let index = this.testIndex.get(n.t);
        if (index === undefined) {
          index = this.p.tests.push(n.t) - 1;
          this.testIndex.set(n.t, index);
        }
        return this.state(CHAR, index, next);
      }
      case "seq": {
        let s = next;
        for (let i = n.items.length - 1; i >= 0; i--) s = this.build(n.items[i], s, groups);
        return s;
      }
      case "alt": {
        const starts = n.items.map((x) => this.build(x, next, groups));
        let s = starts[starts.length - 1];
        for (let i = starts.length - 2; i >= 0; i--) s = this.state(SPLIT, starts[i], s);
        return s;
      }
      case "group": {
        if (n.index === null || !groups) return this.build(n.node, next, groups);
        const close = this.state(SAVE, 2 * n.index + 1, next);
        const body = this.build(n.node, close, groups);
        return this.state(SAVE, 2 * n.index, body);
      }
      case "rep": {
        let s = next;
        if (n.max === Infinity) {
          const loop = this.state(LOOP, -1, -1);
          const body = this.build(n.node, loop, groups);
          if (n.lazy) { this.p.a[loop] = next; this.p.b[loop] = body; }
          else { this.p.a[loop] = body; this.p.b[loop] = next; }
          this.p.exit[loop] = next;
          s = loop;
        } else {
          for (let i = 0; i < n.max - n.min; i++) {
            this.charge();
            const body = this.build(n.node, s, groups);
            s = n.lazy ? this.state(SPLIT, next, body) : this.state(SPLIT, body, next);
          }
        }
        for (let i = 0; i < n.min; i++) {
          this.charge();
          s = this.build(n.node, s, groups);
        }
        return s;
      }
      case "assert":
        return this.state(ASSERT, n.kind, next);
      case "look": {
        const [minLen, maxLen] = lengths(n.node);
        if (n.behind && maxLen === Infinity) throw new Unsupported(); // Python and PCRE refuse it too
        const sub = new Builder(this.p.fold, this.budget).program(n.node, false);
        this.p.looks.push({ prog: sub, behind: n.behind, neg: n.neg, minLen, maxLen });
        return this.state(LOOK, this.p.looks.length - 1, next);
      }
    }
  }
}

/** The groups inside a repeat that can run more than once. */
function repeated(n: Node, under: boolean, out: Set<number>): Set<number> {
  switch (n.k) {
    case "seq": case "alt": for (const x of n.items) repeated(x, under, out); break;
    case "group": if (under && n.index !== null) out.add(n.index); repeated(n.node, under, out); break;
    case "rep": repeated(n.node, under || n.max > 1, out); break;
    case "look": repeated(n.node, under, out); break;
  }
  return out;
}

const cache = new Map<string, CompiledRegex | null>();
let cachedStates = 0;

/** A pattern ready to run, or null (see the module notes). Kept for reuse. */
export function compileRegex(pattern: string, dialect: RegexDialect, ignoreCase = false): CompiledRegex | null {
  const key = `${dialect}/${ignoreCase ? "i" : ""}/${pattern}`;
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  let out: CompiledRegex | null = null;
  const budget: BuildBudget = { states: MAX_STATES, built: MAX_BUILD };
  try {
    const parser = new Parser(pattern, dialect);
    const tree = parser.parse();
    if (parser.groups > MAX_GROUPS) throw new Unsupported();
    const icase = ignoreCase || parser.ignoreCase;
    const fold: Fold = !icase ? NO_FOLD : dialect === "posix" ? ASCII_FOLD : UNICODE_FOLD;
    const prog = new Builder(fold, budget).program(tree, true);
    out = { dialect, groups: parser.groups, ignoreCase: icase, lookGroups: parser.lookGroups, repeatedGroups: repeated(tree, false, new Set()), prog };
  } catch (e) {
    if (!(e instanceof Unsupported) && !(e instanceof SyntaxError) && !(e instanceof RangeError)) throw e;
    out = null;
  }
  // Bounded by the states the compiled patterns hold, not only by how many there are.
  cachedStates += MAX_STATES - Math.max(0, budget.states);
  if (cache.size >= 2000 || cachedStates > MAX_CACHED_STATES) {
    cache.clear();
    cachedStates = MAX_STATES - Math.max(0, budget.states);
  }
  cache.set(key, out);
  return out;
}

// --- running ---------------------------------------------------------------------------------

/** The text as code points (posix: as UTF-8 bytes), and where each starts in the string (a
 * byte inside a character: where that character starts). */
interface Subject { cps: ArrayLike<number>; at: number[]; text: string; bytes: Uint8Array | null }

let lastSubjects: Subject[] = [];

function subject(text: string, bytes: boolean): Subject {
  // The tester runs one message through many rules: read it once.
  const hit = lastSubjects.find((s) => s.text === text && !!s.bytes === bytes);
  if (hit) return hit;
  const cps: number[] = [];
  const at: number[] = [];
  for (let i = 0; i < text.length;) {
    const cp = text.codePointAt(i)!;
    const width = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (bytes) for (let k = 0; k < width; k++) at.push(i);
    else { cps.push(cp); at.push(i); }
    i += cp > 0xffff ? 2 : 1;
  }
  at.push(text.length);
  const b = bytes ? encoder.encode(text) : null;
  const out: Subject = { cps: b ?? cps, at, text, bytes: b };
  lastSubjects = [out, ...lastSubjects.slice(0, 1)];
  return out;
}

class OverBudget extends Error {}

interface Thread { pc: number; caps: Int32Array | null }

/** Marks of the states already on a list, by generation (no clearing between steps). */
class Marks {
  private gen = 0;
  private readonly m: Int32Array;
  constructor(size: number) { this.m = new Int32Array(size); }
  next() { this.gen++; }
  has(pc: number) { return this.m[pc] === this.gen; }
  set(pc: number) { this.m[pc] = this.gen; }
}

class Machine {
  private readonly lookCache = new Map<string, boolean>();
  /** Two lists of marks per program, made once. */
  private readonly marks = new Map<number, [Marks, Marks]>();
  private readonly subj: Subject;
  private readonly budget: RegexBudget;
  /** Where the text starts for ^, \b and look-behinds (rsyslog's match N searches what is
   * left behind the match before as a text of its own). */
  base = 0;
  constructor(subj: Subject, budget: RegexBudget) {
    this.subj = subj;
    this.budget = budget;
  }

  private marksFor(p: Program): [Marks, Marks] {
    let m = this.marks.get(p.id);
    if (!m) {
      this.spend(1 + (p.op.length >> 3));
      m = [new Marks(p.op.length), new Marks(p.op.length)];
      this.marks.set(p.id, m);
    }
    return m;
  }

  private spend(n: number) {
    this.budget.left -= n;
    if (this.budget.left < 0) throw new OverBudget();
  }

  private holds(kind: AssertKind, pos: number): boolean {
    const { cps } = this.subj;
    const n = cps.length;
    const before = pos > this.base && ASCII_WORD(cps[pos - 1]);
    const after = pos < n && ASCII_WORD(cps[pos]);
    switch (kind) {
      case "bol": return pos === this.base;
      case "eol": case "end": return pos === n;
      case "eolnl": return pos === n || (pos === n - 1 && cps[n - 1] === NEWLINE);
      case "wordb": return before !== after;
      case "nwordb": return before === after;
    }
  }

  private look(p: Program, index: number, pos: number): boolean {
    const key = `${p.id}:${index}:${pos}:${this.base}`;
    const hit = this.lookCache.get(key);
    if (hit !== undefined) return hit;
    const l = p.looks[index];
    let found = false;
    if (!l.behind) found = this.run(l.prog, pos, pos, "any", false) !== null;
    else {
      for (let j = Math.max(this.base, pos - l.maxLen); j <= pos - l.minLen && !found; j++) {
        found = this.run(l.prog, j, j, "endsAt", false, pos) !== null;
      }
    }
    found = found !== l.neg;
    this.lookCache.set(key, found);
    return found;
  }

  /** Add a thread and every state it reaches without taking a character, in priority order. */
  private add(p: Program, list: Thread[], marks: Marks, pc0: number, caps0: Int32Array | null, pos: number) {
    const stack: Thread[] = [{ pc: pc0, caps: caps0 }];
    while (stack.length) {
      const { pc, caps } = stack.pop()!;
      const op = p.op[pc];
      // States with one way on need no mark: only a SPLIT or a LOOP leads back.
      if (op !== SAVE && op !== ASSERT && op !== LOOK) {
        if (marks.has(pc)) {
          // Back at a repeat's head without taking a character: as PCRE and Python, that
          // empty round (and what it captured) ends the repeat.
          if (op === LOOP) stack.push({ pc: p.exit[pc], caps });
          continue;
        }
        marks.set(pc);
      }
      this.spend(1);
      switch (op) {
        case SPLIT: case LOOP:
          stack.push({ pc: p.b[pc], caps }, { pc: p.a[pc] as number, caps });
          break;
        case SAVE: {
          let c = caps;
          if (c) {
            this.spend(c.length >> 3); // the copy costs in proportion to the groups
            c = Int32Array.from(c);
            c[p.a[pc] as number] = pos;
          }
          stack.push({ pc: p.b[pc], caps: c });
          break;
        }
        case ASSERT:
          if (this.holds(p.a[pc] as AssertKind, pos)) stack.push({ pc: p.b[pc], caps });
          break;
        case LOOK:
          if (this.look(p, p.a[pc] as number, pos)) stack.push({ pc: p.b[pc], caps });
          break;
        default:
          list.push({ pc, caps });
      }
    }
  }

  /**
   * Run a program over the text, a match starting at each position from `from` on (only at
   * `anchor` when given). `mode`: "posix" the leftmost-longest match, "perl" the leftmost
   * first, "any" whether there is one, "endsAt" whether one ends at `endAt`. With `nslots`,
   * the threads keep their captures (slot 0 the start, 1 the end). The match's captures, or
   * null.
   */
  run(p: Program, from: number, anchor: number | null, mode: "posix" | "perl" | "any" | "endsAt", groups: boolean, endAt = -1, nslots = 2): Int32Array | null {
    const n = this.subj.cps.length;
    let [marks, nmarks] = this.marksFor(p);
    let clist: Thread[] = [];
    let best: Int32Array | null = null;
    marks.next();
    for (let pos = from; pos <= n; pos++) {
      // A match may start here, after those under way (which come first).
      if (best === null && (anchor === null || pos === anchor)) {
        if (groups) this.spend(nslots >> 3);
        this.add(p, clist, marks, p.start, groups ? new Int32Array(nslots).fill(-1) : null, pos);
      }
      if (!clist.length && (best !== null || (anchor !== null && pos >= anchor))) break;
      const nlist: Thread[] = [];
      nmarks.next();
      for (const t of clist) {
        this.spend(1);
        if (p.op[t.pc] === MATCH) {
          if (mode === "any") return Int32Array.of(-1, pos);
          if (mode === "endsAt") {
            if (pos === endAt) return Int32Array.of(-1, pos);
            continue;
          }
          this.spend(nslots >> 3);
          const caps = Int32Array.from(t.caps!);
          caps[1] = pos;
          if (mode === "perl") { best = caps; break; } // later threads have lower priority
          if (best === null || caps[0] < best[0] || (caps[0] === best[0] && pos > best[1])) best = caps;
          continue;
        }
        if (pos < n && takes(p.tests[p.a[t.pc] as number], this.subj.cps[pos], p.fold)) {
          if (mode === "posix" && best !== null && t.caps![0] > best[0]) continue;
          this.add(p, nlist, nmarks, p.b[t.pc], t.caps, pos + 1);
        }
      }
      clist = nlist;
      [marks, nmarks] = [nmarks, marks];
      if (mode === "endsAt" && pos >= endAt) break;
    }
    return best;
  }
}

const budgetOf = (b: number | RegexBudget): RegexBudget => (typeof b === "number" ? { left: b } : b);

/** A match's captures as text (posix: its bytes read as UTF-8) and offsets in the string. */
function matchOf(rx: CompiledRegex, s: Subject, caps: Int32Array): RegexMatch {
  const groups: (string | undefined)[] = [];
  const spans: [number, number][] = [];
  for (let g = 0; g <= rx.groups; g++) {
    const a = caps[2 * g], b = caps[2 * g + 1];
    const took = a >= 0 && b >= 0;
    groups.push(!took ? undefined : s.bytes ? decoder.decode(s.bytes.subarray(a, b)) : s.text.slice(s.at[a], s.at[b]));
    spans.push(took ? [s.at[a], s.at[b]] : [-1, -1]);
  }
  return { index: s.at[caps[0]], end: s.at[caps[1]], groups, spans };
}

/**
 * Match number `nth` (0: the first) as rsyslog counts them: each next one is searched for in
 * what follows the one before, as a text of its own. Null when there are not that many, or
 * undefined when finding out would take more than the budget (a number of steps, or one shared
 * with other searches).
 */
export function regexExecNth(rx: CompiledRegex, text: string, nth: number, budget: number | RegexBudget = DEFAULT_BUDGET): RegexMatch | null | undefined {
  const s = subject(text, rx.dialect === "posix");
  const m = new Machine(s, budgetOf(budget));
  const slots = 2 * (rx.groups + 1);
  try {
    let caps = m.run(rx.prog, 0, null, rx.dialect, true, -1, slots);
    // An empty match where the search starts is found again each time: rsyslog keeps it.
    for (let i = 0; caps && i < nth && caps[1] > m.base; i++) {
      m.base = caps[1];
      caps = m.run(rx.prog, m.base, null, rx.dialect, true, -1, slots);
    }
    return caps ? matchOf(rx, s, caps) : null;
  } catch (e) {
    if (e instanceof OverBudget) return undefined;
    throw e;
  }
}

/** The first match in the text (as the dialect picks it), null when there is none, or
 * undefined when finding out would take more than the budget. */
export function regexExec(rx: CompiledRegex, text: string, budget: number | RegexBudget = DEFAULT_BUDGET): RegexMatch | null | undefined {
  return regexExecNth(rx, text, 0, budget);
}

/** Whether the pattern matches anywhere in the text; undefined when finding out would take
 * more than the budget. */
export function regexTest(rx: CompiledRegex, text: string, budget: number | RegexBudget = DEFAULT_BUDGET): boolean | undefined {
  const m = new Machine(subject(text, rx.dialect === "posix"), budgetOf(budget));
  try {
    return m.run(rx.prog, 0, null, "any", false) !== null;
  } catch (e) {
    if (e instanceof OverBudget) return undefined;
    throw e;
  }
}
