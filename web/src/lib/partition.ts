/**
 * An Ingest Processor partition (a pipeline's `partition`, SPL2 boolean expression) and the
 * catalog objects it selects. The expressions Ingest Processor writes are of these forms:
 *
 *   sourcetype == "f5:bigip:syslog" AND index == "prod"
 *   match(sourcetype, /^f5:.+:irule$/) AND match(index, /(prod_)?web/)
 *   match(host, /^web[1]5.example.com/i) AND sourcetype == "stream:http"
 *   source == "C:\\Program Files\\app\\log\\file.log"
 *
 * also with OR, NOT, parentheses, `!=`, `like(field, "web%")` and `field IN ("a", "b")`.
 * Fields other than host, source, sourcetype and index (`_raw`...) are unknown to the
 * catalog: a test of one is neither true nor false.
 */
import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";

export const PARTITION_FIELDS = ["sourcetype", "index", "host", "source"] as const;
export type PartitionField = (typeof PARTITION_FIELDS)[number];

export type Expr =
  | { kind: "and" | "or"; parts: Expr[] }
  | { kind: "not"; part: Expr }
  | { kind: "test"; field: string; op: "==" | "!=" | "match" | "like" | "in"; values: string[]; flags?: string; text: string };

export class PartitionError extends Error {}

type Tok = { t: "id" | "str" | "re" | "op" | "(" | ")" | ","; v: string; flags?: string };

/** The tokens of an expression; a `/` where a value is expected starts a regular expression. */
function tokens(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const valueNext = () => {
    const last = out[out.length - 1];
    return !last || last.t === "(" || last.t === "," || last.t === "op";
  };
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(" || c === ")" || c === ",") { out.push({ t: c, v: c }); i++; continue; }
    if (c === '"' || c === "'") {
      let s = "";
      i++;
      while (i < src.length && src[i] !== c) {
        if (src[i] === "\\" && i + 1 < src.length) { s += src[i + 1]; i += 2; continue; }
        s += src[i++];
      }
      if (i >= src.length) throw new PartitionError("a string is not closed");
      i++;
      out.push({ t: "str", v: s });
      continue;
    }
    if (c === "/" && valueNext()) {
      let s = "", cls = false;
      i++;
      while (i < src.length && (src[i] !== "/" || cls)) {
        if (src[i] === "\\" && i + 1 < src.length) { s += src[i] + src[i + 1]; i += 2; continue; }
        if (src[i] === "[") cls = true;
        else if (src[i] === "]") cls = false;
        s += src[i++];
      }
      if (i >= src.length) throw new PartitionError("a regular expression is not closed");
      i++;
      let flags = "";
      while (i < src.length && /[a-z]/i.test(src[i])) flags += src[i++];
      out.push({ t: "re", v: s, flags });
      continue;
    }
    const two = src.slice(i, i + 2);
    if (two === "==" || two === "!=" || two === "<>") { out.push({ t: "op", v: two === "<>" ? "!=" : two }); i += 2; continue; }
    if (c === "=") { out.push({ t: "op", v: "==" }); i++; continue; }
    if (c === "!") { out.push({ t: "op", v: "NOT" }); i++; continue; }
    if (two === "&&") { out.push({ t: "op", v: "AND" }); i += 2; continue; }
    if (two === "||") { out.push({ t: "op", v: "OR" }); i += 2; continue; }
    const m = /^[A-Za-z_][\w.:]*/.exec(src.slice(i));
    if (m) {
      const word = m[0].toUpperCase();
      out.push(["AND", "OR", "NOT", "IN"].includes(word) ? { t: "op", v: word } : { t: "id", v: m[0] });
      i += m[0].length;
      continue;
    }
    const n = /^-?\d+(\.\d+)?/.exec(src.slice(i));
    if (n) { out.push({ t: "str", v: n[0] }); i += n[0].length; continue; }
    throw new PartitionError(`unexpected "${c}"`);
  }
  return out;
}

/** Parse a partition expression (PartitionError when it is not one this reads). */
export function parsePartition(src: string): Expr {
  if (src.length > 5000) throw new PartitionError("too long");
  const toks = tokens(src);
  let pos = 0;
  const peek = () => toks[pos];
  const isOp = (v: string) => peek()?.t === "op" && peek()!.v === v;
  const expect = (t: Tok["t"]) => {
    const k = toks[pos++];
    if (!k || k.t !== t) throw new PartitionError(`expected ${t === "id" ? "a field" : t === "str" ? "a value" : `"${t}"`}`);
    return k;
  };
  const value = (): Tok => {
    const k = toks[pos++];
    if (!k || (k.t !== "str" && k.t !== "re" && k.t !== "id")) throw new PartitionError("expected a value");
    return k;
  };
  const or = (): Expr => {
    const parts = [and()];
    while (isOp("OR")) { pos++; parts.push(and()); }
    return parts.length === 1 ? parts[0] : { kind: "or", parts };
  };
  const and = (): Expr => {
    const parts = [not()];
    // SPL2 also joins terms by a space: `a == "x" b == "y"`.
    while (isOp("AND") || (peek() && (peek()!.t === "id" || peek()!.t === "(" || isOp("NOT")))) {
      if (isOp("AND")) pos++;
      parts.push(not());
    }
    return parts.length === 1 ? parts[0] : { kind: "and", parts };
  };
  const not = (): Expr => {
    if (isOp("NOT")) { pos++; return { kind: "not", part: not() }; }
    return atom();
  };
  const atom = (): Expr => {
    const k = peek();
    if (!k) throw new PartitionError("the expression ends too soon");
    if (k.t === "(") { pos++; const e = or(); expect(")"); return e; }
    const start = pos;
    const id = expect("id");
    const text = () => toks.slice(start, pos).map((x) => (x.t === "str" ? JSON.stringify(x.v) : x.t === "re" ? `/${x.v}/${x.flags ?? ""}` : x.v)).join(" ");
    if (peek()?.t === "(") {
      // A function of a field: match(field, /re/), like(field, "pat%").
      const fn = id.v.toLowerCase();
      pos++;
      const field = expect("id").v;
      expect(",");
      const v = value();
      expect(")");
      if (fn === "match" || fn === "regex") return { kind: "test", field, op: "match", values: [v.v], flags: v.flags, text: text() };
      if (fn === "like") return { kind: "test", field, op: "like", values: [v.v], text: text() };
      throw new PartitionError(`unknown function ${id.v}`);
    }
    if (isOp("IN")) {
      pos++;
      expect("(");
      const values = [value().v];
      while (peek()?.t === ",") { pos++; values.push(value().v); }
      expect(")");
      return { kind: "test", field: id.v, op: "in", values, text: text() };
    }
    const op = toks[pos++];
    if (!op || op.t !== "op" || (op.v !== "==" && op.v !== "!=")) throw new PartitionError(`expected == or != after ${id.v}`);
    const v = value();
    if (v.t === "re") return { kind: "test", field: id.v, op: "match", values: [v.v], flags: v.flags, text: text() };
    return { kind: "test", field: id.v, op: op.v as "==" | "!=", values: [v.v], text: text() };
  };
  const e = or();
  if (pos < toks.length) throw new PartitionError(`unexpected "${toks[pos].v}"`);
  return e;
}

/** A test of one value: true, false, or undefined (cannot tell). */
type Test = (value: string) => boolean;

const testCache = new WeakMap<Expr, Test | null>();

function testOf(e: Extract<Expr, { kind: "test" }>): Test | null {
  if (testCache.has(e)) return testCache.get(e)!;
  let t: Test | null = null;
  try {
    if (e.op === "match") {
      let src = e.values[0];
      let flags = (e.flags ?? "").replace(/[^ims]/g, "");
      // PCRE's inline (?i) at the start: JavaScript takes it as a flag.
      const inline = /^\(\?([ims]+)\)/.exec(src);
      if (inline) { src = src.slice(inline[0].length); flags += inline[1]; }
      const re = new RegExp(src, [...new Set(flags)].join(""));
      t = (v) => re.test(v);
    } else if (e.op === "like") {
      const re = new RegExp(`^${e.values[0].replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".")}$`, "s");
      t = (v) => re.test(v);
    } else if (e.op === "in" || e.op === "==") {
      const set = new Set(e.values);
      t = (v) => set.has(v);
    } else {
      const s = e.values[0];
      t = (v) => v !== s;
    }
  } catch {
    t = null;
  }
  testCache.set(e, t);
  return t;
}

/** The fields an expression tests (lower case). */
export function fieldsOf(e: Expr, out = new Set<string>()): Set<string> {
  if (e.kind === "test") out.add(e.field.toLowerCase());
  else if (e.kind === "not") fieldsOf(e.part, out);
  else for (const p of e.parts) fieldsOf(p, out);
  return out;
}

/** Each test, with whether it sits under a NOT. */
export function testsOf(e: Expr, negated = false, out: { test: Extract<Expr, { kind: "test" }>; negated: boolean }[] = []) {
  if (e.kind === "test") out.push({ test: e, negated });
  else if (e.kind === "not") testsOf(e.part, !negated, out);
  else for (const p of e.parts) testsOf(p, negated, out);
  return out;
}

export type Values = Partial<Record<PartitionField, string>>;

/** The expression on some field values: true, false or undefined (a field it needs is not known). */
export function evaluate(e: Expr, values: Values): boolean | undefined {
  switch (e.kind) {
    case "test": {
      const field = e.field.toLowerCase() as PartitionField;
      const v = values[field];
      const t = testOf(e);
      if (v === undefined || !t) return undefined;
      return t(v);
    }
    case "not": {
      const r = evaluate(e.part, values);
      return r === undefined ? undefined : !r;
    }
    case "and": {
      let unknown = false;
      for (const p of e.parts) {
        const r = evaluate(p, values);
        if (r === false) return false;
        if (r === undefined) unknown = true;
      }
      return unknown ? undefined : true;
    }
    case "or": {
      let unknown = false;
      for (const p of e.parts) {
        const r = evaluate(p, values);
        if (r === true) return true;
        if (r === undefined) unknown = true;
      }
      return unknown ? undefined : false;
    }
  }
}

export interface PartitionRow {
  values: Values;
  /** The catalog objects of each value. */
  objects: Partial<Record<PartitionField, Entity>>;
  /** true: it matches; undefined: it may (a field the expression tests is not known for it). */
  result: true | undefined;
}

export interface PartitionMatch {
  fields: PartitionField[];
  /** Fields the expression tests that the catalog has no objects for (_raw...). */
  otherFields: string[];
  /** The objects of each field that some test of that field (not under a NOT) selects. */
  byField: Partial<Record<PartitionField, Entity[]>>;
  /** Combinations of host, sourcetype, index and source the catalog knows that it selects. */
  rows: PartitionRow[];
  /** More rows than kept. */
  truncated: boolean;
}

const MAX_ROWS = 500;
const MAX_EVALS = 300_000;

/**
 * The catalog objects a partition selects, on one stack's objects where it has them (else
 * all). Each field alone: the objects its tests select. Together: the combinations the
 * catalog knows (a host sends a sourcetype; a sourcetype or source is in an index) on which
 * the whole expression holds, or may hold when a field it tests is not known there.
 */
/** The parts of a catalog a partition is matched against. */
export type PartitionCatalog = Pick<Catalog, "ofType" | "eachEdgeOfType">;

export function matchPartition(catalog: PartitionCatalog, e: Expr, instance?: string): PartitionMatch {
  const used = fieldsOf(e);
  const fields = PARTITION_FIELDS.filter((f) => used.has(f));
  const otherFields = [...used].filter((f) => !(PARTITION_FIELDS as readonly string[]).includes(f));
  const of = (type: PartitionField): Entity[] => {
    const all = catalog.ofType(type);
    const own = instance ? all.filter((x) => x.instance === instance) : [];
    return own.length ? own : all;
  };
  const byField: PartitionMatch["byField"] = {};
  for (const f of fields) {
    const tests = testsOf(e).filter((x) => !x.negated && x.test.field.toLowerCase() === f).map((x) => testOf(x.test)).filter((t): t is Test => !!t);
    if (tests.length) byField[f] = of(f).filter((x) => tests.some((t) => t(x.name)));
  }

  const rows: PartitionRow[] = [];
  let truncated = false;
  let evals = 0;
  const consider = (objects: PartitionRow["objects"]) => {
    if (++evals > MAX_EVALS) { truncated = true; return; }
    const values: Values = {};
    for (const [k, v] of Object.entries(objects)) values[k as PartitionField] = v!.name;
    const r = evaluate(e, values);
    if (r === false) return;
    if (rows.length >= MAX_ROWS) { truncated = true; return; }
    rows.push({ values, objects, result: r === true ? true : undefined });
  };
  const linked = (x: Entity, type: string, out: boolean): Entity[] => {
    const found: Entity[] = [];
    catalog.eachEdgeOfType(x.id, out, "feeds", (_edge, other) => { if (other?.type === type) found.push(other); });
    return found;
  };

  if (fields.length === 1) {
    // One field: each of its objects alone.
    for (const x of of(fields[0])) consider({ [fields[0]]: x });
  } else if (fields.length > 1) {
    const wants = (f: PartitionField) => used.has(f);
    if (wants("source")) {
      // Sources know their indexes; their hosts and sourcetypes are not linked.
      for (const s of of("source")) {
        const idx = wants("index") ? linked(s, "index", true) : [];
        if (!idx.length) consider({ source: s });
        for (const i of idx) consider({ source: s, index: i });
        if (truncated) break;
      }
    } else {
      // Sourcetypes, with the indexes they are in and the hosts that send them.
      for (const st of of("sourcetype")) {
        const idx: (Entity | undefined)[] = wants("index") ? linked(st, "index", true) : [];
        const hosts: (Entity | undefined)[] = wants("host") ? linked(st, "host", false) : [];
        for (const i of idx.length ? idx : [undefined]) {
          for (const h of hosts.length ? hosts : [undefined]) {
            consider({ sourcetype: st, ...(i ? { index: i } : {}), ...(h ? { host: h } : {}) });
          }
        }
        if (truncated) break;
      }
      if (!wants("sourcetype") && wants("index") && wants("host")) {
        // Hosts and the indexes they send to: their observed indexes, and those of the sourcetypes they send.
        rows.length = 0;
        evals = 0;
        truncated = false;
        const indexes = new Map(of("index").map((i) => [i.name, i]));
        for (const h of of("host")) {
          const found = new Map<string, Entity>();
          for (const n of ((h.properties as { observed?: { indexes?: string[] } } | undefined)?.observed?.indexes ?? [])) {
            const i = indexes.get(n);
            if (i) found.set(i.id, i);
          }
          for (const st of linked(h, "sourcetype", true)) for (const i of linked(st, "index", true)) found.set(i.id, i);
          for (const i of found.values()) consider({ host: h, index: i });
          if (truncated) break;
        }
      }
    }
  }
  return { fields, otherFields, byField, rows, truncated };
}

/**
 * What a pipeline whose preview partition is ``src`` reads: every catalog object in a combination on which
 * the whole partition holds (at most ``cap`` of each field). Undefined when there is no partition, it is not
 * read, or it tests none of sourcetype, host, index and source.
 */
export function partitionReads(catalog: PartitionCatalog, src: string | undefined, instance?: string, cap = 500): Entity[] | undefined {
  if (!src) return undefined;
  let e: Expr;
  try { e = parsePartition(src); } catch { return undefined; }
  const m = matchPartition(catalog, e, instance);
  if (!m.fields.length) return undefined;
  const out = new Map<string, Entity>();
  const counts: Partial<Record<PartitionField, number>> = {};
  for (const r of m.rows) {
    if (!r.result) continue;
    for (const [f, x] of Object.entries(r.objects) as [PartitionField, Entity][]) {
      if (out.has(x.id) || (counts[f] ?? 0) >= cap) continue;
      counts[f] = (counts[f] ?? 0) + 1;
      out.set(x.id, x);
    }
  }
  return [...out.values()];
}
