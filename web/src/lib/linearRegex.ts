/**
 * Regular expressions run without backtracking: a Pike machine over the parsed pattern, which
 * takes time linear in the length of the text (times the size of the pattern), so no pattern
 * from a catalog can freeze the page. JavaScript's RegExp backtracks: `^(a+)+$` on thirty
 * characters takes seconds.
 *
 * Two dialects:
 * - `posix`: the patterns the build converts rsyslog's POSIX regexes to (rsyslog.py
 *   regex_to_python), matched as glibc does: the leftmost match, and of those the longest;
 *   `.` matches a newline; `$` only at the end.
 * - `perl`: a Splunk host_regex (PCRE), matched as Python's re (the build's check) and PCRE
 *   do: the leftmost match, the first alternative that matches; `.` not a newline.
 *
 * `compileRegex` gives null for a pattern that is not valid, or that uses what this does not
 * run: a back reference, an inline flag other than a leading (?i), a look-behind of no fixed
 * length, a POSIX class in brackets ([[:alpha:]], read differently by PCRE and Python), a
 * Unicode property and the like. `\d`, `\w`, `\s` and `\b` are ASCII.
 */

export type RegexDialect = "posix" | "perl";

/** Characters a step takes: sorted, merged ranges [lo, hi, lo, hi, ...], or their complement. */
interface CharTest { neg: boolean; r: number[] }

type Node =
  | { k: "char"; t: CharTest }
  | { k: "seq"; items: Node[] }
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
/** Work allowed for one search by default: a step of one thread counts one. */
export const DEFAULT_BUDGET = 2_000_000;
const MAX_NESTING = 100;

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

/** The other cases of a character (simple case mappings only). */
function caseVariants(c: number): number[] {
  const s = String.fromCodePoint(c);
  const out: number[] = [];
  for (const v of [s.toLowerCase(), s.toUpperCase()]) {
    const cp = v.codePointAt(0);
    if (cp !== undefined && cp !== c && v.length === String.fromCodePoint(cp).length && !out.includes(cp)) out.push(cp);
  }
  return out;
}

// --- reading a pattern -----------------------------------------------------------------------

class Parser {
  i = 0;
  groups = 0;
  ignoreCase = false;
  depth = 0;
  private readonly s: string;
  private readonly dialect: RegexDialect;
  constructor(s: string, dialect: RegexDialect) {
    this.s = s;
    this.dialect = dialect;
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
    const node = this.alt();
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
        r.push(lo, hi);
      } else r.push(lo, lo);
    }
    return { k: "char", t: { neg, r: merge(r) } };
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

class Builder {
  readonly p: Program = { id: ++programs, op: [], a: [], b: [], exit: [], tests: [], looks: [], start: 0 };
  private readonly ignoreCase: boolean;
  private readonly budget: { states: number };
  constructor(ignoreCase: boolean, budget: { states: number }) {
    this.ignoreCase = ignoreCase;
    this.budget = budget;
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

  private test(t: CharTest): CharTest {
    if (!this.ignoreCase) return t;
    const r = [...t.r];
    // Add the other case of each letter in the ranges (ranges of letters are short).
    for (let i = 0; i < t.r.length; i += 2) {
      const lo = t.r[i], hi = Math.min(t.r[i + 1], lo + 0x3000);
      for (let c = lo; c <= hi; c++) for (const v of caseVariants(c)) r.push(v, v);
    }
    return { neg: t.neg, r: merge(r) };
  }

  private build(n: Node, next: number, groups: boolean): number {
    switch (n.k) {
      case "char": {
        this.p.tests.push(this.test(n.t));
        return this.state(CHAR, this.p.tests.length - 1, next);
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
            const body = this.build(n.node, s, groups);
            s = n.lazy ? this.state(SPLIT, next, body) : this.state(SPLIT, body, next);
          }
        }
        for (let i = 0; i < n.min; i++) s = this.build(n.node, s, groups);
        return s;
      }
      case "assert":
        return this.state(ASSERT, n.kind, next);
      case "look": {
        const [minLen, maxLen] = lengths(n.node);
        if (n.behind && maxLen === Infinity) throw new Unsupported(); // Python and PCRE refuse it too
        const sub = new Builder(this.ignoreCase, this.budget).program(n.node, false);
        this.p.looks.push({ prog: sub, behind: n.behind, neg: n.neg, minLen, maxLen });
        return this.state(LOOK, this.p.looks.length - 1, next);
      }
    }
  }
}

const cache = new Map<string, CompiledRegex | null>();

/** A pattern ready to run, or null (see the module notes). Kept for reuse. */
export function compileRegex(pattern: string, dialect: RegexDialect, ignoreCase = false): CompiledRegex | null {
  const key = `${dialect}/${ignoreCase ? "i" : ""}/${pattern}`;
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  let out: CompiledRegex | null = null;
  try {
    const parser = new Parser(pattern, dialect);
    const tree = parser.parse();
    const icase = ignoreCase || parser.ignoreCase;
    const prog = new Builder(icase, { states: MAX_STATES }).program(tree, true);
    out = { dialect, groups: parser.groups, ignoreCase: icase, prog };
  } catch (e) {
    if (!(e instanceof Unsupported) && !(e instanceof SyntaxError) && !(e instanceof RangeError)) throw e;
    out = null;
  }
  if (cache.size > 2000) cache.clear();
  cache.set(key, out);
  return out;
}

// --- running ---------------------------------------------------------------------------------

/** The text as code points, and where each starts in the string. */
interface Subject { cps: number[]; at: number[]; text: string }

function subject(text: string): Subject {
  const cps: number[] = [];
  const at: number[] = [];
  for (let i = 0; i < text.length;) {
    const cp = text.codePointAt(i)!;
    cps.push(cp);
    at.push(i);
    i += cp > 0xffff ? 2 : 1;
  }
  at.push(text.length);
  return { cps, at, text };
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
  private readonly subj: Subject;
  private readonly budget: { left: number };
  constructor(subj: Subject, budget: { left: number }) {
    this.subj = subj;
    this.budget = budget;
  }

  private spend(n: number) {
    this.budget.left -= n;
    if (this.budget.left < 0) throw new OverBudget();
  }

  private holds(kind: AssertKind, pos: number): boolean {
    const { cps } = this.subj;
    const n = cps.length;
    const before = pos > 0 && ASCII_WORD(cps[pos - 1]);
    const after = pos < n && ASCII_WORD(cps[pos]);
    switch (kind) {
      case "bol": return pos === 0;
      case "eol": case "end": return pos === n;
      case "eolnl": return pos === n || (pos === n - 1 && cps[n - 1] === NEWLINE);
      case "wordb": return before !== after;
      case "nwordb": return before === after;
    }
  }

  private look(p: Program, index: number, pos: number): boolean {
    const key = `${p.id}:${index}:${pos}`;
    const hit = this.lookCache.get(key);
    if (hit !== undefined) return hit;
    const l = p.looks[index];
    let found = false;
    if (!l.behind) found = this.run(l.prog, pos, pos, "any", false) !== null;
    else {
      for (let j = Math.max(0, pos - l.maxLen); j <= pos - l.minLen && !found; j++) {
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
          if (c) { c = Int32Array.from(c); c[p.a[pc] as number] = pos; }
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
    const cur = new Marks(p.op.length);
    const nxt = new Marks(p.op.length);
    let clist: Thread[] = [];
    let best: Int32Array | null = null;
    let marks = cur, nmarks = nxt;
    marks.next();
    for (let pos = from; pos <= n; pos++) {
      // A match may start here, after those under way (which come first).
      if (best === null && (anchor === null || pos === anchor)) {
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
          const caps = Int32Array.from(t.caps!);
          caps[1] = pos;
          if (mode === "perl") { best = caps; break; } // later threads have lower priority
          if (best === null || caps[0] < best[0] || (caps[0] === best[0] && pos > best[1])) best = caps;
          continue;
        }
        if (pos < n && inRanges(p.tests[p.a[t.pc] as number].r, this.subj.cps[pos]) !== p.tests[p.a[t.pc] as number].neg) {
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

function exec(rx: CompiledRegex, s: Subject, from: number, budget: number): RegexMatch | null | undefined {
  const m = new Machine(s, { left: budget });
  try {
    const caps = m.run(rx.prog, from, null, rx.dialect, true, -1, 2 * (rx.groups + 1));
    if (!caps) return null;
    const groups: (string | undefined)[] = [];
    const spans: [number, number][] = [];
    for (let g = 0; g <= rx.groups; g++) {
      const a = caps[2 * g], b = caps[2 * g + 1];
      const took = a >= 0 && b >= 0;
      groups.push(took ? s.text.slice(s.at[a], s.at[b]) : undefined);
      spans.push(took ? [s.at[a], s.at[b]] : [-1, -1]);
    }
    return { index: s.at[caps[0]], end: s.at[caps[1]], groups, spans };
  } catch (e) {
    if (e instanceof OverBudget) return undefined;
    throw e;
  }
}

/** The first match in the text (as the dialect picks it), null when there is none, or
 * undefined when finding out would take more than `budget` steps. */
export function regexExec(rx: CompiledRegex, text: string, budget = DEFAULT_BUDGET): RegexMatch | null | undefined {
  return exec(rx, subject(text), 0, budget);
}

/** Whether the pattern matches anywhere in the text; undefined when finding out would take
 * more than `budget` steps. */
export function regexTest(rx: CompiledRegex, text: string, budget = DEFAULT_BUDGET): boolean | undefined {
  const m = new Machine(subject(text), { left: budget });
  try {
    return m.run(rx.prog, 0, null, "any", false) !== null;
  } catch (e) {
    if (e instanceof OverBudget) return undefined;
    throw e;
  }
}
