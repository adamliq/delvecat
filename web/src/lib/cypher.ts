/**
 * A read-only Cypher subset over the catalog: every object a node (labelled with its type),
 * every relationship an edge (typed reads, uses, contains, grantsAccess…), deployment servers
 * included (has, holds, passesAppsTo, clientOf, is). Enough of the language to ask graph questions without writing code:
 *
 *   MATCH (r:role)-[:grantsAccess]->(c:capability) WHERE c.risk = "high" RETURN r.name, c.name
 *
 * Supported: MATCH (one or more, comma-separated patterns), node labels and inline
 * properties, relationship types (a|b), directions, variable length (*, *2, *1..3), WHERE
 * with = <> < > <= >= =~ CONTAINS / STARTS WITH / ENDS WITH / IN / IS [NOT] NULL, AND / OR /
 * XOR / NOT, pattern predicates (WHERE NOT (i)<-[:reads]-()), functions (count, collect, min,
 * max, sum, avg, size, toLower, toUpper, type, labels, id, exists), RETURN [DISTINCT] with
 * AS, ORDER BY, SKIP, LIMIT. Labels and relationship types match regardless of case and
 * underscores (:SavedSearch, :saved_search, -[:READS_FIELD]-).
 */
import type { Edge, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { deploymentLinks, isServer, SERVER, server, serverInstances } from "./deploymentGraph";

// --- tokens -------------------------------------------------------------------------------

type Tok = { k: "id" | "str" | "num" | "p" | "end"; v: string; at: number };

export class CypherError extends Error {
  constructor(message: string, public at?: number) { super(message); }
}

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const two = ["<>", "<=", ">=", "=~", ".."];
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (/[A-Za-z_$]/.test(c)) {
      let j = i + 1;
      while (j < src.length && /[A-Za-z0-9_$]/.test(src[j])) j++;
      out.push({ k: "id", v: src.slice(i, j), at: i }); i = j; continue;
    }
    if (c === "`") {
      const j = src.indexOf("`", i + 1);
      if (j < 0) throw new CypherError("A name in backticks is not closed", i);
      out.push({ k: "id", v: src.slice(i + 1, j), at: i }); i = j + 1; continue;
    }
    if (/[0-9]/.test(c)) {
      let j = i + 1;
      while (j < src.length && /[0-9]/.test(src[j])) j++;
      if (src[j] === "." && /[0-9]/.test(src[j + 1] ?? "")) { j++; while (j < src.length && /[0-9]/.test(src[j])) j++; }
      out.push({ k: "num", v: src.slice(i, j), at: i }); i = j; continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1, s = "";
      while (j < src.length && src[j] !== c) {
        if (src[j] === "\\" && j + 1 < src.length) { const n = src[j + 1]; s += n === "n" ? "\n" : n === "t" ? "\t" : n; j += 2; } else s += src[j++];
      }
      if (j >= src.length) throw new CypherError("A string is not closed", i);
      out.push({ k: "str", v: s, at: i }); i = j + 1; continue;
    }
    const t = src.slice(i, i + 2);
    if (two.includes(t)) { out.push({ k: "p", v: t, at: i }); i += 2; continue; }
    if ("()[]{}:,.|*-<>=+".includes(c)) { out.push({ k: "p", v: c, at: i }); i++; continue; }
    throw new CypherError(`Unexpected "${c}"`, i);
  }
  out.push({ k: "end", v: "", at: src.length });
  return out;
}

// --- syntax -------------------------------------------------------------------------------

interface NodePat { v?: string; labels: string[]; props: [string, Expr][] }
interface RelPat { v?: string; types: string[]; dir: "out" | "in" | "any"; min: number; max: number; varLen: boolean; props: [string, Expr][] }
interface Pattern { nodes: NodePat[]; rels: RelPat[] }
type Expr =
  | { t: "lit"; v: unknown }
  | { t: "var"; name: string }
  | { t: "prop"; of: Expr; key: string }
  | { t: "list"; items: Expr[] }
  | { t: "fn"; name: string; args: Expr[]; star?: boolean; distinct?: boolean }
  | { t: "op"; op: string; a: Expr; b?: Expr }
  | { t: "pat"; p: Pattern };
interface ReturnItem { e: Expr; as: string; agg: boolean }
interface Query { patterns: Pattern[]; where?: Expr; ret: ReturnItem[] | "*"; distinct: boolean; order: { e: Expr; desc: boolean }[]; skip: number; limit?: number }

const CLAUSES = new Set(["MATCH", "WHERE", "RETURN", "ORDER", "SKIP", "LIMIT", "AND", "OR", "XOR"]);
const AGG = new Set(["count", "collect", "min", "max", "sum", "avg"]);

function parse(src: string): Query {
  const ts = tokenize(src);
  let i = 0;
  const peek = (o = 0) => ts[i + o];
  const kw = (w: string, o = 0) => peek(o).k === "id" && peek(o).v.toUpperCase() === w;
  const p = (s: string, o = 0) => peek(o).k === "p" && peek(o).v === s;
  const fail = (msg: string): never => { throw new CypherError(`${msg} (found ${peek().k === "end" ? "the end" : `"${peek().v}"`})`, peek().at); };
  const eatP = (s: string) => { if (!p(s)) fail(`Expected "${s}"`); i++; };
  const eatKw = (w: string) => { if (!kw(w)) fail(`Expected ${w}`); i++; };
  const ident = (what: string) => { if (peek().k !== "id") fail(`Expected ${what}`); return ts[i++].v; };

  const props = (): [string, Expr][] => {
    const out: [string, Expr][] = [];
    if (!p("{")) return out;
    i++;
    while (!p("}")) {
      const k = ident("a property name"); eatP(":"); out.push([k, expr()]);
      if (p(",")) i++; else if (!p("}")) fail('Expected "," or "}"');
    }
    i++;
    return out;
  };
  const node = (): NodePat => {
    eatP("(");
    const n: NodePat = { labels: [], props: [] };
    if (peek().k === "id") n.v = ts[i++].v;
    while (p(":")) { i++; n.labels.push(ident("a label")); while (p("|")) { i++; n.labels.push(ident("a label")); } }
    n.props = props();
    eatP(")");
    return n;
  };
  const rel = (): RelPat => {
    const r: RelPat = { types: [], dir: "any", min: 1, max: 1, varLen: false, props: [] };
    if (p("<")) { i++; r.dir = "in"; }
    eatP("-");
    if (p("[")) {
      i++;
      if (peek().k === "id") r.v = ts[i++].v;
      if (p(":")) { i++; r.types.push(ident("a relationship type")); while (p("|")) { i++; if (p(":")) i++; r.types.push(ident("a relationship type")); } }
      if (p("*")) {
        i++; r.varLen = true; r.min = 1; r.max = 6;
        if (peek().k === "num") { r.min = Number(ts[i++].v); r.max = r.min; }
        if (p("..")) { i++; r.max = peek().k === "num" ? Number(ts[i++].v) : 6; }
        if (r.max > 10) throw new CypherError("Paths are limited to 10 hops", peek().at);
      }
      r.props = props();
      eatP("]");
    }
    eatP("-");
    if (p(">")) { i++; if (r.dir === "in") fail("A relationship has one direction"); r.dir = "out"; }
    return r;
  };
  const pattern = (): Pattern => {
    const pt: Pattern = { nodes: [node()], rels: [] };
    while (p("-") || (p("<") && p("-", 1))) { pt.rels.push(rel()); pt.nodes.push(node()); }
    return pt;
  };

  // Expressions, loosest first.
  const expr = (): Expr => orE();
  const orE = (): Expr => { let a = xorE(); while (kw("OR")) { i++; a = { t: "op", op: "or", a, b: xorE() }; } return a; };
  const xorE = (): Expr => { let a = andE(); while (kw("XOR")) { i++; a = { t: "op", op: "xor", a, b: andE() }; } return a; };
  const andE = (): Expr => { let a = notE(); while (kw("AND")) { i++; a = { t: "op", op: "and", a, b: notE() }; } return a; };
  const notE = (): Expr => (kw("NOT") ? (i++, { t: "op", op: "not", a: notE() }) : cmp());
  const cmp = (): Expr => {
    const a = add();
    for (const op of ["=", "<>", "<=", ">=", "<", ">", "=~"]) if (p(op)) { i++; return { t: "op", op, a, b: add() }; }
    if (kw("CONTAINS")) { i++; return { t: "op", op: "contains", a, b: add() }; }
    if (kw("STARTS") && kw("WITH", 1)) { i += 2; return { t: "op", op: "starts", a, b: add() }; }
    if (kw("ENDS") && kw("WITH", 1)) { i += 2; return { t: "op", op: "ends", a, b: add() }; }
    if (kw("IN")) { i++; return { t: "op", op: "in", a, b: add() }; }
    if (kw("IS")) { i++; const not = kw("NOT") ? (i++, true) : false; eatKw("NULL"); return { t: "op", op: not ? "notnull" : "null", a }; }
    return a;
  };
  const add = (): Expr => { let a = unary(); while (p("+") || (p("-") && !p("[", 1) && !p("-", 1))) { const op = ts[i++].v; a = { t: "op", op, a, b: unary() }; } return a; };
  const unary = (): Expr => (p("-") ? (i++, { t: "op", op: "neg", a: postfix() }) : postfix());
  const postfix = (): Expr => {
    let e = atom();
    while (p(".") && peek(1).k === "id") { i++; e = { t: "prop", of: e, key: ts[i++].v }; }
    return e;
  };
  const atom = (): Expr => {
    const t = peek();
    if (t.k === "str") { i++; return { t: "lit", v: t.v }; }
    if (t.k === "num") { i++; return { t: "lit", v: Number(t.v) }; }
    if (p("[")) { i++; const items: Expr[] = []; while (!p("]")) { items.push(expr()); if (p(",")) i++; else if (!p("]")) fail('Expected "," or "]"'); } i++; return { t: "list", items }; }
    if (p("(")) {
      // A pattern (a)-[..]-(b) used as a test, else an expression in brackets.
      const save = i;
      try { const pt = pattern(); if (pt.rels.length) return { t: "pat", p: pt }; } catch { /* not a pattern */ }
      i = save; i++;
      const e = expr(); eatP(")"); return e;
    }
    if (t.k === "id") {
      const u = t.v.toUpperCase();
      if (u === "TRUE") { i++; return { t: "lit", v: true }; }
      if (u === "FALSE") { i++; return { t: "lit", v: false }; }
      if (u === "NULL") { i++; return { t: "lit", v: null }; }
      if (p("(", 1)) {
        const name = t.v.toLowerCase(); i += 2;
        if (name === "exists") { const save = i; try { const pt = pattern(); if (pt.rels.length && p(")")) { i++; return { t: "pat", p: pt }; } } catch { /* an expression */ } i = save; }
        if (p("*")) { i++; eatP(")"); return { t: "fn", name, args: [], star: true }; }
        const distinct = kw("DISTINCT") ? (i++, true) : false;
        const args: Expr[] = [];
        while (!p(")")) { args.push(expr()); if (p(",")) i++; else if (!p(")")) fail('Expected "," or ")"'); }
        i++;
        return { t: "fn", name, args, distinct };
      }
      // A clause word where a value should be: "WHERE n.name = RETURN n" is missing the value.
      if (CLAUSES.has(u)) fail("Expected a value");
      i++;
      return { t: "var", name: t.v };
    }
    return fail("Expected a value");
  };
  const hasAgg = (e: Expr): boolean => e.t === "fn" ? AGG.has(e.name) || e.args.some(hasAgg) : e.t === "op" ? hasAgg(e.a) || (!!e.b && hasAgg(e.b)) : e.t === "prop" ? hasAgg(e.of) : e.t === "list" ? e.items.some(hasAgg) : false;

  const q: Query = { patterns: [], ret: [], distinct: false, order: [], skip: 0 };
  if (!kw("MATCH")) fail("A query starts with MATCH");
  while (kw("MATCH")) {
    i++;
    q.patterns.push(pattern());
    while (p(",")) { i++; q.patterns.push(pattern()); }
    if (kw("WHERE")) { i++; const w = expr(); q.where = q.where ? { t: "op", op: "and", a: q.where, b: w } : w; }
  }
  eatKw("RETURN");
  if (kw("DISTINCT")) { i++; q.distinct = true; }
  if (p("*")) { i++; q.ret = "*"; } else {
    const items: ReturnItem[] = [];
    do {
      if (p(",")) i++;
      const start = peek().at;
      const e = expr();
      const text = src.slice(start, peek().at).trim();
      let as = text;
      if (kw("AS")) { i++; as = ident("a column name"); }
      items.push({ e, as, agg: hasAgg(e) });
    } while (p(","));
    q.ret = items;
  }
  if (kw("ORDER")) {
    i++; eatKw("BY");
    do {
      if (p(",")) i++;
      const e = expr();
      let desc = false;
      if (kw("DESC") || kw("DESCENDING")) { i++; desc = true; } else if (kw("ASC") || kw("ASCENDING")) i++;
      q.order.push({ e, desc });
    } while (p(","));
  }
  if (kw("SKIP")) { i++; q.skip = Number(peek().k === "num" ? ts[i++].v : fail("Expected a number")); }
  if (kw("LIMIT")) { i++; q.limit = Number(peek().k === "num" ? ts[i++].v : fail("Expected a number")); }
  if (peek().k !== "end") fail("Unexpected text after the query");
  return q;
}

// --- the graph --------------------------------------------------------------------------------

export interface Rel { type: string; from: string; to: string }
/** A label or relationship type compared loosely ("deployment_server" is deploymentServer);
 * remembered, as a query compares the few types there are hundreds of thousands of times. */
const normed = new Map<string, string>();
const norm = (s: string) => {
  let v = normed.get(s);
  if (v === undefined) {
    v = s.replace(/[_\s-]/g, "").toLowerCase();
    if (normed.size < 10_000) normed.set(s, v);
  }
  return v;
};
const STANDARD = new Set(["id", "name", "type", "app", "owner", "instance", "displayName", "description", "product"]);

interface Graph {
  node(id: string): Entity | undefined;
  /** A node's relationships each way: the catalog's own, then the added ones (deployment
   * servers), without copying either list. */
  /** Each relationship one way (``out``: from it), with the object at its other end, of the
   * catalog ``types`` only if given (``typed``: true for those, false for the deployment
   * links, whatever their type); ``f`` returns false to stop. */
  each(id: string, out: boolean, f: (r: Rel, other: Entity | undefined, typed: boolean) => boolean | void, types?: string[]): boolean;
  /** The catalog's relationship types. */
  edgeTypes(): string[];
  ofLabel(label: string): Entity[] | undefined;
  all(): Entity[];
  byName(name: string): Entity[];
}

const graphs = new WeakMap<Catalog, Graph>();
function graphOf(catalog: Catalog): Graph {
  let g = graphs.get(catalog);
  if (g) return g;
  const servers = serverInstances(catalog).map((i) => server(catalog, i)!).filter(Boolean);
  const serverIds = new Map(servers.map((s) => [s.id, s]));
  // Deployment servers' links (has, holds, passes apps to, is), each way.
  const extraOut = new Map<string, Rel[]>(), extraIn = new Map<string, Rel[]>();
  const push = (m: Map<string, Rel[]>, k: string, r: Rel) => { const l = m.get(k); if (l) l.push(r); else m.set(k, [r]); };
  const seen = new Set<string>();
  for (const s of servers) {
    for (const n of deploymentLinks(catalog, s.id)) {
      const key = `${n.link.source}>${n.link.target}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const r = { type: n.link.kind.replace(/ (\w)/g, (_, c: string) => c.toUpperCase()), from: n.link.source, to: n.link.target };
      push(extraOut, r.from, r); push(extraIn, r.to, r);
    }
  }
  for (const c of catalog.ofType("deploymentClient")) {
    // Every client to the deployment server it phones home to.
    if (serverIds.has(`${SERVER}:${c.instance}`)) { const r = { type: "clientOf", from: c.id, to: `${SERVER}:${c.instance}` }; push(extraOut, r.from, r); push(extraIn, r.to, r); }
    // A client that is itself a deployment server (the next tier).
    for (const n of deploymentLinks(catalog, c.id)) if (isServer(n.entity)) {
      const r = { type: "is", from: n.link.source, to: n.link.target };
      if (!seen.has(`${r.from}>${r.to}`)) { seen.add(`${r.from}>${r.to}`); push(extraOut, r.from, r); push(extraIn, r.to, r); }
    }
  }
  const types = new Map<string, string>();
  for (const t of catalog.entityTypes()) if (!types.has(norm(t))) types.set(norm(t), t);
  let names: Map<string, Entity[]> | undefined;
  g = {
    node: (id) => catalog.byId.get(id) ?? serverIds.get(id),
    // The catalog's own edges as they are (no list made per step), plus the deployment links.
    each: (id, out, f, types) => {
      // A catalog object's other end is the catalog's (or a deployment server).
      const fe = (e: Edge, other: Entity | undefined) => f(e as Rel, other ?? serverIds.get(out ? e.to : e.from), !!types);
      if (types) { for (const t of types) if (!catalog.eachEdgeOfType(id, out, t, fe)) return false; }
      else if (!catalog.eachEdge(id, out, fe)) return false;
      for (const r of (out ? extraOut : extraIn).get(id) ?? []) if (f(r, g!.node(out ? r.to : r.from), false) === false) return false;
      return true;
    },
    edgeTypes: () => catalog.edgeTypes(),
    ofLabel: (label) => {
      const n = norm(label);
      if (n === norm(SERVER)) return servers;
      const t = types.get(n);
      return t ? catalog.ofType(t as Entity["type"]) : [];
    },
    // Deployment servers are in the catalog when it was loaded with them (withDeploymentServers).
    all: () => [...catalog.entities, ...servers.filter((s) => !catalog.byId.has(s.id))],
    byName: (name) => {
      if (!names) {
        names = new Map();
        for (const e of [...catalog.entities, ...servers.filter((s) => !catalog.byId.has(s.id))]) {
          const k = e.name.toLowerCase();
          const l = names.get(k); if (l) l.push(e); else names.set(k, [e]);
        }
      }
      return names.get(name.toLowerCase()) ?? [];
    },
  };
  graphs.set(catalog, g);
  return g;
}

// --- values ---------------------------------------------------------------------------------

type Val = unknown;
const isNode = (v: Val): v is Entity => !!v && typeof v === "object" && "id" in (v as object) && "type" in (v as object) && "name" in (v as object);
const isRel = (v: Val): v is Rel => !!v && typeof v === "object" && "from" in (v as object) && "to" in (v as object) && "type" in (v as object) && !("name" in (v as object));
function propOf(v: Val, key: string): Val {
  if (v === null || v === undefined) return null;
  if (isNode(v)) {
    if (STANDARD.has(key)) return (v as unknown as Record<string, unknown>)[key] ?? null;
    if (key === "label") return v.type;
    const p = (v.properties as Record<string, unknown> | undefined) ?? {};
    if (key in p) return p[key] ?? null;
    const o = p.observed as Record<string, unknown> | undefined;
    if (o && key in o) return o[key] ?? null;
    return (v as unknown as Record<string, unknown>)[key] ?? null;
  }
  if (isRel(v)) return (v as unknown as Record<string, unknown>)[key] ?? null;
  if (typeof v === "object") return (v as Record<string, unknown>)[key] ?? null;
  return null;
}
const eq = (a: Val, b: Val): boolean => {
  if (a === null || b === null || a === undefined || b === undefined) return false;
  if (isNode(a) && isNode(b)) return a.id === b.id;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, k) => eq(x, b[k]));
  if (typeof a === "string" && typeof b === "string") return a === b;
  return a === b;
};
const cmpVals = (a: Val, b: Val): number => {
  if (a === b) return 0;
  if (a === null || a === undefined) return 1;
  if (b === null || b === undefined) return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(isNode(a) ? a.name : a).localeCompare(String(isNode(b) ? b.name : b));
};
const keyOf = (v: Val): string => (isNode(v) ? `n:${v.id}` : isRel(v) ? `r:${v.from}>${v.to}:${v.type}` : JSON.stringify(v));

// --- matching -------------------------------------------------------------------------------

/** The names a match has bound, read like a Map: each binding extends the one before it by a
 * name, so a match costs one small object rather than a copy of every name (a query can
 * match hundreds of thousands of times). A name bound again reads as its latest value. */
class Binding {
  constructor(private readonly up: Binding | null, private readonly k: string, private readonly v: Val) {}
  get(name: string): Val {
    for (let b: Binding = this; b.up; b = b.up) if (b.k === name) return b.v;
    return undefined;
  }
  has(name: string): boolean {
    for (let b: Binding = this; b.up; b = b.up) if (b.k === name) return true;
    return false;
  }
  with(name: string, v: Val): Binding {
    return new Binding(this, name, v);
  }
  /** The names in the order bound, each with its latest value. */
  private map(): Map<string, Val> {
    const chain: Binding[] = [];
    for (let b: Binding = this; b.up; b = b.up) chain.push(b);
    const m = new Map<string, Val>();
    for (let i = chain.length - 1; i >= 0; i--) m.set(chain[i].k, chain[i].v);
    return m;
  }
  keys(): IterableIterator<string> {
    return this.map().keys();
  }
  values(): IterableIterator<Val> {
    return this.map().values();
  }
}
const NONE = new Binding(null, "", null);

/** A value as a key for grouping or DISTINCT: objects by identity, text and numbers as they
 * are, anything else by its text (marked, so it cannot equal a name). */
const groupKey = (v: Val): unknown => (isNode(v) || v === null || typeof v !== "object" ? v : `\u0001${keyOf(v)}`);

export interface CypherResult {
  columns: string[];
  rows: Val[][];
  /** Every object in the results, for drawing them. */
  nodeIds: string[];
  truncated: boolean;
  ms: number;
}

export interface CypherOptions { maxSteps?: number; maxRows?: number }

export function runCypher(catalog: Catalog, src: string, opts: CypherOptions = {}): CypherResult {
  const t0 = performance.now();
  const q = parse(src);
  const g = graphOf(catalog);
  const maxSteps = opts.maxSteps ?? 2_000_000, maxRows = opts.maxRows ?? 5000;
  let steps = 0;
  const tick = () => { if (++steps > maxSteps) throw new CypherError("The query looks at too much of the catalog: give a node a label or a name to start from, e.g. (i:index {name: \"main\"}), or ask for fewer hops"); };

  const evalE = (e: Expr, b: Binding): Val => {
    switch (e.t) {
      case "lit": return e.v;
      case "var": { if (!b.has(e.name)) throw new CypherError(`"${e.name}" is not defined in MATCH`); return b.get(e.name); }
      case "prop": return propOf(evalE(e.of, b), e.key);
      case "list": return e.items.map((x) => evalE(x, b));
      case "pat": return matchPattern(e.p, b, 1).length > 0;
      case "fn": {
        const a = e.args.map((x) => evalE(x, b));
        switch (e.name) {
          case "tolower": return typeof a[0] === "string" ? a[0].toLowerCase() : null;
          case "toupper": return typeof a[0] === "string" ? a[0].toUpperCase() : null;
          case "size": case "length": return Array.isArray(a[0]) ? a[0].length : typeof a[0] === "string" ? a[0].length : null;
          case "type": return isRel(a[0]) ? a[0].type : Array.isArray(a[0]) ? (a[0] as Rel[]).map((r) => r.type) : null;
          case "labels": return isNode(a[0]) ? [a[0].type] : null;
          case "id": return isNode(a[0]) ? a[0].id : null;
          case "coalesce": return a.find((x) => x !== null && x !== undefined) ?? null;
          case "tostring": return a[0] === null || a[0] === undefined ? null : isNode(a[0]) ? a[0].name : String(a[0]);
          default: throw new CypherError(AGG.has(e.name) ? `${e.name}() belongs in RETURN` : `Unknown function ${e.name}()`);
        }
      }
      case "op": {
        const A = () => evalE(e.a, b), B = () => evalE(e.b!, b);
        switch (e.op) {
          case "and": return !!A() && !!B();
          case "or": return !!A() || !!B();
          case "xor": return !!A() !== !!B();
          case "not": return !A();
          case "=": return eq(A(), B());
          case "<>": { const x = A(), y = B(); return x !== null && y !== null && x !== undefined && y !== undefined && !eq(x, y); }
          case "<": case ">": case "<=": case ">=": {
            const x = A(), y = B();
            if (x === null || y === null || x === undefined || y === undefined) return false;
            const c = cmpVals(x, y);
            return e.op === "<" ? c < 0 : e.op === ">" ? c > 0 : e.op === "<=" ? c <= 0 : c >= 0;
          }
          case "=~": { const x = A(), y = B(); if (typeof x !== "string" || typeof y !== "string") return false; try { return new RegExp(`^(?:${y})$`).test(x); } catch { throw new CypherError(`Not a regular expression: ${y}`); } }
          case "contains": { const x = A(), y = B(); return typeof x === "string" && typeof y === "string" ? x.toLowerCase().includes(y.toLowerCase()) : Array.isArray(x) ? x.some((v) => eq(v, y)) : false; }
          case "starts": { const x = A(), y = B(); return typeof x === "string" && typeof y === "string" && x.toLowerCase().startsWith(y.toLowerCase()); }
          case "ends": { const x = A(), y = B(); return typeof x === "string" && typeof y === "string" && x.toLowerCase().endsWith(y.toLowerCase()); }
          case "in": { const x = A(), y = B(); return Array.isArray(y) && y.some((v) => eq(v, x)); }
          case "null": { const x = A(); return x === null || x === undefined; }
          case "notnull": { const x = A(); return x !== null && x !== undefined; }
          case "+": { const x = A(), y = B(); return typeof x === "number" && typeof y === "number" ? x + y : Array.isArray(x) ? [...x, ...(Array.isArray(y) ? y : [y])] : `${x ?? ""}${y ?? ""}`; }
          case "-": { const x = A(), y = B(); return typeof x === "number" && typeof y === "number" ? x - y : null; }
          case "neg": { const x = A(); return typeof x === "number" ? -x : null; }
        }
      }
    }
    return null;
  };

  // A pattern's labels and types, as written and compared loosely: an exact type is one
  // lookup (a query checks millions of relationships).
  const loose = new WeakMap<object, Set<string> | null>();
  const looseOf = (key: object, names: string[]) => {
    let set = loose.get(key);
    if (set === undefined) loose.set(key, (set = names.length ? new Set([...names, ...names.map(norm)]) : null));
    return set;
  };
  const nodeOk = (n: Entity, pat: NodePat, b: Binding): boolean => {
    const labels = looseOf(pat, pat.labels);
    if (labels && !labels.has(n.type) && !labels.has(norm(n.type))) return false;
    for (const [k, e] of pat.props) {
      const want = evalE(e, b), have = propOf(n, k);
      // Names and other text match regardless of case.
      if (typeof want === "string" && typeof have === "string" ? want.toLowerCase() !== have.toLowerCase() : !eq(have, want)) return false;
    }
    return true;
  };
  const relOk = (r: Rel, pat: RelPat) => {
    const types = looseOf(pat, pat.types);
    return !types || types.has(r.type) || types.has(norm(r.type));
  };
  /** The catalog's relationship types a pattern asks for (undefined: any). */
  const typesOf = new WeakMap<RelPat, string[] | undefined>();
  const catalogTypes = (pat: RelPat) => {
    if (!typesOf.has(pat)) typesOf.set(pat, pat.types.length ? g.edgeTypes().filter((t) => relOk({ type: t } as Rel, pat)) : undefined);
    return typesOf.get(pat);
  };
  /** Each step from a node along one relationship pattern: the rel, the other end's id and
   * the object there (if any), to ``f`` (false: stop). */
  const eachStep = (id: string, pat: RelPat, forward: boolean, f: (r: Rel, other: string, node: Entity | undefined) => boolean | void): void => {
    // Walking the pattern backwards turns its direction round.
    const dir = forward ? pat.dir : pat.dir === "out" ? "in" : pat.dir === "in" ? "out" : "any";
    const types = catalogTypes(pat);
    // Relationships found by type need no checking again.
    if (dir !== "in" && !g.each(id, true, (r, n, typed) => { tick(); return typed || relOk(r, pat) ? f(r, r.to, n) : true; }, types)) return;
    if (dir !== "out") g.each(id, false, (r, n, typed) => { tick(); return typed || relOk(r, pat) ? f(r, r.from, n) : true; }, types);
  };

  // Names and ids WHERE fixes (x.name = "web", AND-ed): a pattern can start from that object
  // as from (x {name: "web"}). WHERE still decides; this only narrows where matching starts.
  const pinned = new Map<string, [string, Expr]>();
  const pin = (e: Expr) => {
    if (e.t !== "op") return;
    if (e.op === "and") { pin(e.a); if (e.b) pin(e.b); return; }
    if (e.op !== "=" || !e.b) return;
    for (const [x, y] of [[e.a, e.b], [e.b, e.a]]) {
      if (x.t === "prop" && x.of.t === "var" && (x.key === "name" || x.key === "id") && y.t === "lit" && typeof y.v === "string") pinned.set(x.of.name, [x.key, y]);
    }
  };
  if (q.where) pin(q.where);
  const nameOf = (pat: NodePat) => pat.props.find(([k]) => k === "name" || k === "id") ?? (pat.v ? pinned.get(pat.v) : undefined);

  /** Candidates for a node pattern to start from, the fewest first. */
  const candidates = (pat: NodePat, b: Binding): Entity[] => {
    if (pat.v && b.has(pat.v)) { const v = b.get(pat.v); return isNode(v) ? [v] : []; }
    const name = nameOf(pat);
    if (name) {
      const v = evalE(name[1], b);
      if (typeof v === "string") return name[0] === "id" ? [g.node(v)].filter((x): x is Entity => !!x) : g.byName(v);
    }
    if (pat.labels.length) return pat.labels.flatMap((l) => g.ofLabel(l) ?? []);
    return g.all();
  };
  const score = (pat: NodePat, b: Binding) => (pat.v && b.has(pat.v) ? 0 : nameOf(pat) ? 1 : pat.labels.length ? 2 + Math.min(8, Math.log10(1 + pat.labels.reduce((t, l) => t + (g.ofLabel(l)?.length ?? 0), 0))) : 20);

  /** Every way a pattern matches, extending a binding; at most `limit`. */
  /** Every way a pattern matches, extending a binding: to `sink` (which returns false to stop),
   * else collected, at most `limit`. */
  function matchPattern(pt: Pattern, b0: Binding, limit: number, sink?: (b: Binding) => boolean): Binding[] {
    const results: Binding[] = [];
    let stopped = false;
    const emit = (b: Binding) => {
      if (stopped) return;
      if (sink) { if (!sink(b)) stopped = true; return; }
      results.push(b);
      if (results.length >= limit) stopped = true;
    };
    // Start from the node with the fewest candidates, then walk right and left.
    let anchor = 0;
    for (let k = 1; k < pt.nodes.length; k++) if (score(pt.nodes[k], b0) < score(pt.nodes[anchor], b0)) anchor = k;
    const bindNode = (b: Binding, pat: NodePat, n: Entity): Binding | null => {
      if (pat.v) {
        const had = b.get(pat.v);
        if (had !== undefined) return isNode(had) && had.id === n.id ? b : null;
      }
      if (!nodeOk(n, pat, b)) return null;
      if (!pat.v) return b;
      return b.with(pat.v, n);
    };
    const walk = (b: Binding, at: number, id: string, dirRight: boolean, done: () => void, next: (b: Binding) => void) => {
      const k = dirRight ? at : at - 1; // the relationship walked
      if (dirRight ? at >= pt.rels.length : at <= 0) { next(b); return; }
      const rp = pt.rels[k], np = pt.nodes[dirRight ? at + 1 : at - 1];
      const bindRel = (bb: Binding, val: Val): Binding | null => {
        if (!rp.v) return bb;
        const had = bb.get(rp.v);
        if (had !== undefined) return keyOf(had) === keyOf(val) ? bb : null;
        return bb.with(rp.v, val);
      };
      if (!rp.varLen) {
        eachStep(id, rp, dirRight, (r, other, n) => {
          if (stopped) return false;
          if (!n) return;
          const b1 = bindRel(b, r); if (!b1) return;
          const b2 = bindNode(b1, np, n); if (!b2) return;
          walk(b2, dirRight ? at + 1 : at - 1, other, dirRight, done, next);
        });
        return;
      }
      // Variable length: paths of min..max hops, no object twice.
      const path: Rel[] = [];
      const visited = new Set([id]);
      const go = (cur: string, depth: number) => {
        if (stopped) return;
        if (depth >= rp.min) {
          const n = g.node(cur);
          if (n && (depth > 0)) {
            const b1 = bindRel(b, dirRight ? [...path] : [...path].reverse());
            const b2 = b1 && bindNode(b1, np, n);
            if (b2) walk(b2, dirRight ? at + 1 : at - 1, cur, dirRight, done, next);
          }
        }
        if (depth >= rp.max) return;
        eachStep(cur, rp, dirRight, (r, other) => {
          if (stopped) return false;
          if (visited.has(other)) return;
          visited.add(other); path.push(r);
          go(other, depth + 1);
          path.pop(); visited.delete(other);
        });
      };
      if (rp.min === 0) { const n = g.node(id); const b1 = n && bindNode(bindRel(b, []) ?? b, np, n); if (b1) walk(b1, dirRight ? at + 1 : at - 1, id, dirRight, done, next); }
      go(id, 0);
    };
    for (const start of candidates(pt.nodes[anchor], b0)) {
      tick();
      if (stopped) break;
      const b1 = bindNode(b0, pt.nodes[anchor], start);
      if (!b1) continue;
      walk(b1, anchor, start.id, true, () => undefined, (br) => walk(br, anchor, start.id, false, () => undefined, emit));
    }
    return results;
  }

  // All the patterns, joined on shared names; WHERE once every name is bound. The last
  // pattern's matches stream into the rows (or the groups), so a count or a collect sees
  // every match without keeping them all.
  const ret = q.ret === "*" ? null : q.ret;
  const aggregate = !!ret?.some((r) => r.agg);
  let bindings: Binding[] = [NONE];
  for (let k = 0; k < q.patterns.length - 1; k++) {
    const next: Binding[] = [];
    for (const b of bindings) {
      matchPattern(q.patterns[k], b, Infinity, (m) => { next.push(m); return next.length < 200_000; });
      if (next.length >= 200_000) throw new CypherError("The first patterns match too many objects to join with the next: name or label them more narrowly");
    }
    bindings = next;
  }
  const lastPat = q.patterns[q.patterns.length - 1];

  let items: ReturnItem[] | null = ret;
  const rows: Val[][] = [];
  const behind: Binding[][] = [];
  let truncated = false;
  // Without sorting, grouping or DISTINCT, stop once enough rows are found.
  const stopAt = !aggregate && !q.order.length && !q.distinct ? q.skip + Math.min(q.limit ?? Infinity, maxRows + 1) : Infinity;
  const KEEP = 200_000; // rows kept to sort or make distinct
  const seenRows = q.distinct ? new Set<string>() : null;

  // Grouping: one accumulator per aggregate call per group.
  type Acc = { n: number; vals: Val[]; distinct?: Map<unknown, Val>; min: Val; max: Val; sum: number };
  const aggCalls = (e: Expr, out: Expr[] = []): Expr[] => {
    if (e.t === "fn" && AGG.has(e.name)) out.push(e);
    else if (e.t === "fn") e.args.forEach((a) => aggCalls(a, out));
    else if (e.t === "op") { aggCalls(e.a, out); if (e.b) aggCalls(e.b, out); }
    else if (e.t === "prop") aggCalls(e.of, out);
    else if (e.t === "list") e.items.forEach((a) => aggCalls(a, out));
    return out;
  };
  // Groups by their key: the value itself when there is one (most queries), else their text.
  const groups = new Map<unknown, { key: Val[]; accs: (Acc | undefined)[]; first: Binding; members: Binding[] }>();
  const calls = aggregate ? ret!.flatMap((it) => (it.agg ? aggCalls(it.e) : [])) : [];
  const callAt = new Map(calls.map((c, k) => [c, k]));
  const keyItems = ret ? ret.filter((it) => !it.agg).length : 0, keyAt = ret ? ret.findIndex((it) => !it.agg) : -1;
  const feed = (acc: Acc, call: Expr & { t: "fn" }, b: Binding) => {
    if (call.star) { acc.n++; return; }
    const v = evalE(call.args[0], b);
    if (v === null || v === undefined) return;
    if (call.distinct) { const k = groupKey(v); if (!acc.distinct) acc.distinct = new Map(); if (acc.distinct.has(k)) return; acc.distinct.set(k, v); }
    acc.n++;
    if (call.name === "collect" && acc.vals.length < 1000) acc.vals.push(v);
    if (typeof v === "number") acc.sum += v;
    if (acc.min === null || cmpVals(v, acc.min) < 0) acc.min = v;
    if (acc.max === null || cmpVals(v, acc.max) > 0) acc.max = v;
  };
  const accValue = (call: Expr & { t: "fn" }, acc: Acc | undefined): Val => {
    if (!acc) return call.name === "count" ? 0 : call.name === "collect" ? [] : null;
    switch (call.name) {
      case "count": return acc.n;
      case "collect": return acc.vals;
      case "min": return acc.min;
      case "max": return acc.max;
      case "sum": return acc.sum;
      case "avg": return acc.n ? acc.sum / acc.n : null;
    }
    return null;
  };
  /** An item's value: aggregate calls replaced by their group's result. */
  const accOf = (accs: (Acc | undefined)[], e: Expr) => accs[callAt.get(e) ?? -1];
  const finish = (e: Expr, accs: (Acc | undefined)[], b: Binding): Val => {
    if (e.t === "fn" && AGG.has(e.name)) return accValue(e as Expr & { t: "fn" }, accOf(accs, e));
    if (e.t === "op" || (e.t === "fn" && aggCalls(e).length) || (e.t === "prop" && aggCalls(e).length)) {
      // Work out the parts, then the expression over them.
      let m = b;
      let k = 0;
      const sub = (x: Expr): Expr => {
        if (x.t === "fn" && AGG.has(x.name)) { const name = `__agg${k++}`; m = m.with(name, accValue(x as Expr & { t: "fn" }, accOf(accs, x))); return { t: "var", name }; }
        if (x.t === "op") return { ...x, a: sub(x.a), b: x.b ? sub(x.b) : undefined };
        if (x.t === "fn") return { ...x, args: x.args.map(sub) };
        if (x.t === "prop") return { ...x, of: sub(x.of) };
        return x;
      };
      return evalE(sub(e), m);
    }
    return evalE(e, b);
  };

  const onMatch = (m: Binding): boolean => {
    if (q.where && !evalE(q.where, m)) return true;
    if (!items) items = [...m.keys()].map((v) => ({ e: { t: "var", name: v } as Expr, as: v, agg: false }));
    if (aggregate) {
      const key = items.map((it) => (it.agg ? null : evalE(it.e, m)));
      const ks = keyItems === 1 ? groupKey(key[keyAt]) : key.map(keyOf).join("\u0000");
      let gr = groups.get(ks);
      if (!gr) {
        if (groups.size >= KEEP) { truncated = true; return false; }
        groups.set(ks, (gr = { key, accs: [], first: m, members: [] }));
      }
      if (gr.members.length < 20) gr.members.push(m);
      for (let c = 0; c < calls.length; c++) {
        const acc = (gr.accs[c] ??= { n: 0, vals: [], min: null, max: null, sum: 0 });
        feed(acc, calls[c] as Expr & { t: "fn" }, m);
      }
      return true;
    }
    const row = items.map((it) => evalE(it.e, m));
    if (seenRows) { const s = row.map(keyOf).join("\u0000"); if (seenRows.has(s)) return true; seenRows.add(s); }
    rows.push(row); behind.push([m]);
    if (rows.length >= KEEP) { truncated = true; return false; }
    return rows.length < stopAt;
  };
  for (const b of bindings) {
    let go = true;
    matchPattern(lastPat, b, Infinity, (m) => (go = onMatch(m)));
    if (!go) break;
  }
  if (!items) items = ret ?? [];
  if (!items.length) throw new CypherError("RETURN * needs named nodes or relationships, e.g. (n)");
  const its = items;

  const ctx: Binding[] = [];
  if (aggregate) {
    // Only aggregates, nothing matched: one row (count 0).
    if (!groups.size && its.every((it) => it.agg)) groups.set("", { key: its.map(() => null), accs: [], first: NONE, members: [] });
    for (const gr of groups.values()) {
      const row = its.map((it, k) => (it.agg ? finish(it.e, gr.accs, gr.first) : gr.key[k]));
      rows.push(row); behind.push(gr.members);
    }
  }
  rows.forEach((row, k) => { let m = behind[k][0] ?? NONE; its.forEach((it, j) => { m = m.with(it.as, row[j]); }); ctx.push(m); });

  let order = rows.map((_, k) => k);
  if (q.order.length) {
    // A column by its name or text, else the expression on the row's binding.
    const cols = q.order.map((o) => its.findIndex((it) => (o.e.t === "var" && it.as === o.e.name) || exprText(o.e) === exprText(it.e)));
    const keys = rows.map((_, k) => q.order.map((o, j) => (cols[j] >= 0 ? rows[k][cols[j]] : evalE(o.e, ctx[k]))));
    order.sort((a, b) => {
      for (let j = 0; j < q.order.length; j++) {
        const c = cmpVals(keys[a][j], keys[b][j]);
        if (c) return q.order[j].desc ? -c : c;
      }
      return 0;
    });
  }
  order = order.slice(q.skip, q.limit !== undefined ? q.skip + q.limit : undefined);
  if (order.length > maxRows) { truncated = true; order = order.slice(0, maxRows); }
  if (!aggregate && !q.order.length && !q.distinct && q.limit === undefined && rows.length > q.skip + maxRows) truncated = true;
  const out = order.map((k) => rows[k]);
  const ids = new Set<string>();
  const collect = (v: Val) => { if (isNode(v)) ids.add(v.id); else if (Array.isArray(v)) v.forEach(collect); else if (isRel(v)) { ids.add(v.from); ids.add(v.to); } };
  out.forEach((r) => r.forEach(collect));
  // Also the objects matched behind the rows (a query returning names, or counts).
  for (const k of order) {
    if (ids.size >= 400) break;
    for (const b of behind[k] ?? []) { for (const v of b.values()) collect(v); if (ids.size >= 400) break; }
  }
  return { columns: its.map((it) => it.as), rows: out, nodeIds: [...ids], truncated, ms: Math.round(performance.now() - t0) };
}

const exprText = (e: Expr): string => JSON.stringify(e);

export const isNodeValue = isNode;
export const isRelValue = isRel;

/** Worked examples, each answerable from what the build collects. */
export const CYPHER_EXAMPLES: { title: string; query: string }[] = [
  { title: "High-risk capabilities and the roles that grant them", query: 'MATCH (r:role)-[:grantsAccess]->(c:capability)\nWHERE c.risk = "high"\nRETURN c.name AS capability, collect(r.name) AS roles\nORDER BY capability' },
  { title: "Who can reach an index, through roles and groups", query: 'MATCH (i:index {name: "main"})<-[:grantsAccess]-(r:role)<-[:memberOf]-(m)\nRETURN i.name, r.name AS role, labels(m) AS kind, m.name AS member' },
  { title: "Searches, dashboards and models that read an index", query: 'MATCH (x)-[:reads]->(i:index)\nRETURN i.name AS index, labels(x) AS kind, count(*) AS readers\nORDER BY readers DESC LIMIT 25' },
  { title: "Indexes nobody reads", query: "MATCH (i:index)\nWHERE NOT (i)<-[:reads]-() AND NOT i.name STARTS WITH '_'\nRETURN i.name, i.app ORDER BY i.name" },
  { title: "Roles a role inherits, any depth", query: 'MATCH (r:role {name: "admin"})-[:inherits*1..5]->(p:role)\nRETURN DISTINCT p.name AS inherited' },
  { title: "Deployment servers, their classes and apps", query: "MATCH (ds:deploymentServer)-[:has]->(c:serverClass)-[:deploys]->(a:deploymentApp)\nRETURN ds.name AS server, count(DISTINCT c) AS classes, count(DISTINCT a) AS apps\nORDER BY apps DESC" },
  { title: "Hosts, the deployment client of the same machine, and its classes", query: "MATCH (h:host)-[:sameMachine]-(c:deploymentClient)-[:memberOf]->(s:serverClass)\nRETURN h.name AS host, collect(s.name) AS classes" },
  { title: "Hosts sending data that no deployment server manages", query: "MATCH (h:host)\nWHERE NOT (h)-[:sameMachine]-(:deploymentClient)\nRETURN h.name AS host ORDER BY host" },
  { title: "Apps by the objects they contain", query: "MATCH (a:app)-[:contains]->(o)\nRETURN a.name AS app, count(o) AS objects ORDER BY objects DESC LIMIT 20" },
  { title: "Lookups used by other lookups or searches", query: "MATCH (l:lookup)<-[:uses]-(x)\nRETURN l.name AS lookup, collect(x.name) AS usedBy" },
  { title: "Fields read by searches, the most read first", query: "MATCH (s)-[:readsField]->(f:field)\nRETURN f.name AS field, count(DISTINCT s) AS searches ORDER BY searches DESC LIMIT 20" },
  { title: "Correlation searches and the actions they trigger", query: "MATCH (c:correlationSearch)-[:triggers]->(a)\nRETURN c.name AS detection, collect(a.name) AS actions" },
  { title: "SOAR: detection → label → playbook → asset", query: "MATCH (d:correlationSearch)-[:triggers]->(l:soarLabel)-[:triggers]->(p:soarPlaybook)-[:uses]->(a:soarAsset)\nRETURN d.name AS detection, l.name AS label, p.name AS playbook, collect(DISTINCT a.name) AS assets\nORDER BY detection" },
];

/** A value of a result cell as CSV text: objects by name, relationships by type, lists joined. */
export function cypherCsvText(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (isNodeValue(v)) return (v as Entity).name;
  if (isRelValue(v)) return v.type;
  if (Array.isArray(v)) return v.map(cypherCsvText).join("; ");
  return String(v);
}

/** One result row as CSV cells, for the shared CSV writer. */
export const cypherCsvRow = (row: readonly unknown[]): string[] => row.map(cypherCsvText);
