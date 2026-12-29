/**
 * rsyslog configurations as the optional rsyslog build part stores them (rsyslogConfig and
 * rsyslogDestination objects, see ingestion/src/delvecat_ingest/rsyslog.py), and a tester
 * that runs a message through a configuration's rules as rsyslog does: in order, each rule
 * whose filter matches acts, until one stops. Pure functions (the panel and the tests
 * share them).
 */
import type { Entity } from "../generated/catalog";
import { compileRegex, DEFAULT_BUDGET, type RegexBudget, regexBudget, regexExec, regexExecNth, regexTest } from "./linearRegex";

/** One comparison: a property filter, or one condition of an expression filter. */
export interface RsyslogCondition {
  property?: string;
  /** isequal, contains, startswith, endswith, regex, ereregex, isempty. */
  operator?: string;
  negate?: boolean;
  /** What it compares with (left out of a public catalog). */
  value?: string;
  /** A regex converted for JavaScript (regex and ereregex); null when it could not be. */
  pattern?: string | null;
  ignoreCase?: boolean;
  /** False when the build could not keep it exactly (cleaned text, a regex too complex). */
  evaluable?: boolean;
  tooComplex?: boolean;
}

export interface RsyslogFilter extends RsyslogCondition {
  kind: "selector" | "property" | "expression";
  /** As written (a selector's text, or the filter as the file has it). */
  text?: string;
  /** A selector that takes every message (*.*). */
  all?: boolean;
  /** An expression's conditions (null: not a plain list of comparisons). */
  conditions?: RsyslogCondition[] | null;
  match?: "all" | "any";
}

export interface RsyslogAction {
  type: string;
  template?: string;
  path?: string;
  format?: string;
  /** The key of the destination it writes to ("<config path>#<template or file>"). */
  destination?: string;
  protocol?: string;
  target?: string;
  port?: string;
  ruleset?: string;
  module?: string;
  /** After a stop in the same rule: never runs. */
  dead?: boolean;
}

export interface RsyslogRule {
  order: number;
  ruleset: string;
  line: number;
  filter: RsyslogFilter | null;
  actions?: RsyslogAction[];
  stop: boolean;
  /** A commented-out rule, or one rsyslog turns off (``refused``): shown, never run. */
  disabled?: boolean;
  /** rsyslog turns the rule off: its filter tests a property, or uses a compare operation, that
   * rsyslog does not know. */
  refused?: { line?: number; operator?: string; property?: string };
  destination?: string;
  /** ok, shadowed, partlyShadowed, disabled or refused. */
  status?: string;
  extraStopLines?: number[];
}

export interface TemplateRegex {
  expression?: string;
  pattern?: string | null;
  ere?: boolean;
  submatch?: number;
  /** DFLT, BLANK, ZERO or FIELD: what a value the regex does not match becomes. */
  nomatch?: string;
  match?: number;
  tooComplex?: boolean;
}

export interface TemplatePart {
  text?: string;
  property?: string;
  options?: string;
  secpath?: "replace" | "drop";
  regex?: TemplateRegex;
  from?: string;
  to?: string;
  /** In a destination's path: the folder named after the sender. */
  host?: boolean;
  /** In a destination's path: the sender's name again (the same property as the host folder's). */
  sameHost?: boolean;
}

export interface RsyslogTemplate {
  name: string;
  line?: number;
  kind?: string;
  text?: string;
  parts?: TemplatePart[];
  used?: boolean;
  disabled?: boolean;
}

export interface RsyslogListener {
  protocol: string;
  port?: string;
  address?: string;
  ruleset?: string;
  rateLimitInterval?: string;
  rateLimitBurst?: string;
  line?: number;
  syntax?: string;
}

/** A finding (lint) or a note of the build's checks. */
export interface RsyslogNote {
  check: string;
  line?: number;
  message: string;
  examples?: string[];
  destination?: string;
}

export interface RsyslogConfig {
  path: string;
  lines?: number;
  listeners: RsyslogListener[];
  globals: Record<string, string>;
  globalLines: Record<string, number>;
  modules: string[];
  rulesets: { name: string; queue?: boolean; line?: number }[];
  templates: RsyslogTemplate[];
  rules: RsyslogRule[];
  includes: string[];
  unparsed: number;
  unparsedLines: number[];
  rulesetAtEnd?: string;
  lint: RsyslogNote[];
  notes: RsyslogNote[];
}

export interface RsyslogDestination {
  key?: string;
  config?: string;
  kind?: string;
  template?: string;
  pathTemplate?: string;
  pathParts: TemplatePart[];
  globPath?: string;
  directory?: string;
  hostProperty?: string;
  /** The path's folder (1-based, after the leading /) named after the sender. */
  hostSegment?: number;
  dynamic: string[];
  rules: RsyslogRule[];
  catchAll?: boolean;
  /** It gets messages from other machines (false: only the syslog server's own). */
  remote?: boolean;
  /** No rule writing here finds its template: rsyslog turns those actions off. */
  templateMissing?: boolean;
  lint: RsyslogNote[];
  notes: RsyslogNote[];
  protocol?: string;
  target?: string;
  port?: string;
}

export const DEFAULT_RULESET = "RSYSLOG_DefaultRuleset";

const list = <T>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]).filter((x) => x !== null && x !== undefined) : []);
const record = <T>(v: unknown): Record<string, T> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, T>) : {});
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const objects = (v: unknown): Record<string, unknown>[] => list<unknown>(v).filter((x): x is Record<string, unknown> => typeof x === "object" && !Array.isArray(x));
const strings = (v: unknown): string[] => list<unknown>(v).filter((x): x is string => typeof x === "string");

// A shared or imported catalog may hold any shape: each value is kept only with the type the
// pages expect, so none of them throws on it.

function conditionOf(c: Record<string, unknown>): RsyslogCondition {
  return {
    property: str(c.property),
    operator: str(c.operator),
    negate: c.negate === true,
    value: str(c.value),
    pattern: typeof c.pattern === "string" ? c.pattern : c.pattern === null ? null : undefined,
    ignoreCase: c.ignoreCase === true,
    evaluable: typeof c.evaluable === "boolean" ? c.evaluable : undefined,
    tooComplex: c.tooComplex === true,
  };
}

function filterOf(v: unknown): RsyslogFilter | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const f = v as Record<string, unknown>;
  const kind = f.kind === "selector" || f.kind === "property" || f.kind === "expression" ? f.kind : undefined;
  if (!kind) return { kind: "expression", text: str(f.text), conditions: null, evaluable: false };
  return {
    ...conditionOf(f),
    kind,
    text: str(f.text),
    all: f.all === true,
    conditions: Array.isArray(f.conditions) ? objects(f.conditions).map(conditionOf) : f.conditions === null ? null : undefined,
    match: f.match === "any" ? "any" : f.match === "all" ? "all" : undefined,
  };
}

function actionOf(a: Record<string, unknown>): RsyslogAction {
  return {
    type: str(a.type) ?? "?",
    template: str(a.template), path: str(a.path), format: str(a.format), destination: str(a.destination),
    protocol: str(a.protocol), target: str(a.target), port: str(a.port), ruleset: str(a.ruleset), module: str(a.module),
    dead: a.dead === true,
  };
}

function ruleOf(r: Record<string, unknown>, i: number): RsyslogRule {
  const refused = r.refused && typeof r.refused === "object" ? (r.refused as Record<string, unknown>) : undefined;
  return {
    order: num(r.order) ?? i,
    ruleset: str(r.ruleset) || DEFAULT_RULESET,
    line: num(r.line) ?? 0,
    filter: filterOf(r.filter),
    actions: objects(r.actions).map(actionOf),
    stop: r.stop === true,
    disabled: r.disabled === true,
    refused: refused ? { line: num(refused.line), operator: str(refused.operator), property: str(refused.property) } : undefined,
    destination: str(r.destination),
    status: str(r.status),
    extraStopLines: list<unknown>(r.extraStopLines).filter((x): x is number => typeof x === "number"),
  };
}

function partOf(p: Record<string, unknown>): TemplatePart {
  const rx = p.regex && typeof p.regex === "object" && !Array.isArray(p.regex) ? (p.regex as Record<string, unknown>) : undefined;
  return {
    text: str(p.text),
    property: str(p.property),
    options: str(p.options),
    secpath: p.secpath === "replace" || p.secpath === "drop" ? p.secpath : undefined,
    regex: rx && {
      expression: str(rx.expression),
      pattern: typeof rx.pattern === "string" ? rx.pattern : rx.pattern === null ? null : undefined,
      ere: rx.ere === true,
      submatch: num(rx.submatch),
      nomatch: str(rx.nomatch),
      match: num(rx.match),
      tooComplex: rx.tooComplex === true,
    },
    from: str(p.from),
    to: str(p.to),
    host: p.host === true,
    sameHost: p.sameHost === true ? true : undefined,
  };
}

function noteOf(n: Record<string, unknown>): RsyslogNote | undefined {
  const message = str(n.message);
  if (message === undefined) return undefined;
  return { check: str(n.check) ?? "?", line: num(n.line), message, examples: strings(n.examples), destination: str(n.destination) };
}
const notesOf = (v: unknown) => objects(v).map(noteOf).filter((x): x is RsyslogNote => !!x);

/** An rsyslogConfig object's properties, with every list there (a shared catalog may lack some). */
export function configOf(e: Entity): RsyslogConfig {
  const p = record<unknown>(e.properties);
  const scalar = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : undefined);
  return {
    path: str(p.path) ?? e.name,
    lines: num(p.lines),
    listeners: objects(p.listeners).map((l) => ({
      protocol: str(l.protocol) ?? "?",
      port: str(l.port), address: str(l.address), ruleset: str(l.ruleset),
      rateLimitInterval: str(l.rateLimitInterval), rateLimitBurst: str(l.rateLimitBurst),
      line: num(l.line), syntax: str(l.syntax),
    })),
    globals: Object.fromEntries(Object.entries(record<unknown>(p.globals)).flatMap(([k, v]) => { const x = scalar(v); return x === undefined ? [] : [[k, x]]; })),
    globalLines: Object.fromEntries(Object.entries(record<unknown>(p.globalLines)).filter(([, v]) => typeof v === "number")) as Record<string, number>,
    modules: strings(p.modules),
    rulesets: objects(p.rulesets).filter((r) => typeof r.name === "string").map((r) => ({ name: r.name as string, queue: r.queue === true, line: num(r.line) })),
    templates: objects(p.templates).filter((t) => typeof t.name === "string").map((t) => ({
      name: t.name as string, line: num(t.line), kind: str(t.kind), text: str(t.text),
      parts: objects(t.parts).map(partOf), used: typeof t.used === "boolean" ? t.used : undefined, disabled: t.disabled === true,
    })),
    rules: objects(p.rules).map(ruleOf),
    includes: strings(p.includes),
    unparsed: num(p.unparsed) ?? 0,
    unparsedLines: list<unknown>(p.unparsedLines).filter((x): x is number => typeof x === "number"),
    rulesetAtEnd: str(p.rulesetAtEnd),
    lint: notesOf(p.lint),
    notes: notesOf(p.notes),
  };
}

/** An rsyslogDestination object's properties, with every list there. */
export function destinationOf(e: Entity): RsyslogDestination {
  const p = record<unknown>(e.properties);
  return {
    key: str(p.key),
    config: str(p.config),
    kind: str(p.kind),
    template: str(p.template),
    pathTemplate: str(p.pathTemplate),
    pathParts: objects(p.pathParts).map(partOf),
    globPath: str(p.globPath),
    directory: str(p.directory),
    hostProperty: str(p.hostProperty),
    hostSegment: num(p.hostSegment),
    dynamic: strings(p.dynamic),
    rules: objects(p.rules).map(ruleOf),
    catchAll: p.catchAll === true,
    remote: typeof p.remote === "boolean" ? p.remote : undefined,
    templateMissing: p.templateMissing === true,
    lint: notesOf(p.lint),
    notes: notesOf(p.notes),
    protocol: str(p.protocol),
    target: str(p.target),
    port: str(p.port),
  };
}

/** The id of the destination a rule's action writes to, on the configuration's stack. */
export const destinationId = (instance: string, key: string) => `${instance}:rsyslogDestination:${key}`;

// --- how filters read ----------------------------------------------------------------------

const OPERATOR_WORDS: Record<string, string> = {
  isequal: "is", contains: "contains", startswith: "starts with", endswith: "ends with",
  regex: "matches regex", ereregex: "matches extended regex", isempty: "is empty",
};

/** A filter as the file writes it; with what it compares left out (a public catalog), the
 * property and the comparison alone. */
export function filterText(f: RsyslogFilter | null | undefined): string {
  if (!f) return "every message";
  if (f.text) return f.text;
  if (f.kind === "selector") return "a facility and severity selector";
  if (f.kind === "property") return conditionText(f);
  if (f.conditions?.length) return f.conditions.map(conditionText).join(f.match === "any" ? " or " : " and ");
  return "an expression";
}

function conditionText(c: RsyslogCondition): string {
  const op = OPERATOR_WORDS[c.operator ?? ""] ?? c.operator ?? "?";
  const value = c.operator === "isempty" ? "" : c.value !== undefined ? ` "${c.value}"` : " …";
  return `${c.property ?? "?"} ${c.negate ? "not " : ""}${op}${c.ignoreCase ? " (any case)" : ""}${value}`;
}

/** Whether what a filter compares with was left out (a catalog built with the public redaction
 * profile keeps only the property and the comparison). */
export function filterRedacted(f: RsyslogFilter | null | undefined): boolean {
  if (!f || f.kind === "selector") return false;
  if (f.kind === "property") return f.value === undefined && f.operator !== "isempty";
  if (f.kind === "expression") return f.text === undefined && (f.conditions ?? []).some((c) => c.value === undefined && c.operator !== "isempty");
  return false;
}

// --- the message a tester runs ---------------------------------------------------------------

export interface TestMessage {
  hostname?: string;
  fromhostIp?: string;
  fromhost?: string;
  programname?: string;
  msg?: string;
  /** A facility name (user when not given, as rsyslog takes a message with no priority). */
  facility?: string;
  /** A severity name (notice when not given). */
  severity?: string;
}

const ALIASES: Record<string, string> = {
  source: "hostname", "app-name": "programname", syslogpriority: "syslogseverity", "syslogpriority-text": "syslogseverity-text",
};

const FACILITIES: Record<string, number> = {
  kern: 0, user: 1, mail: 2, daemon: 3, auth: 4, security: 4, syslog: 5, lpr: 6, news: 7, uucp: 8, cron: 9,
  authpriv: 10, ftp: 11, ntp: 12, audit: 13, alert: 14, clock: 15,
  local0: 16, local1: 17, local2: 18, local3: 19, local4: 20, local5: 21, local6: 22, local7: 23,
};
const SEVERITIES: Record<string, number> = {
  emerg: 0, panic: 0, alert: 1, crit: 2, err: 3, error: 3, warning: 4, warn: 4, notice: 5, info: 6, debug: 7,
};
/** Facility and severity names, in their numeric order, for a picker. */
export const FACILITY_NAMES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
  "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];
export const SEVERITY_NAMES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

const facilityName = (f?: string) => (f && f.toLowerCase() in FACILITIES ? f.toLowerCase() : "user");
const severityName = (s?: string) => (s && s.toLowerCase() in SEVERITIES ? s.toLowerCase() : "notice");

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

/** Lower case as rsyslog writes it (the C locale): ASCII letters only. */
const asciiLower = (s: string) => s.replace(/[A-Z]+/g, (x) => x.toLowerCase());
const asciiUpper = (s: string) => s.replace(/[a-z]+/g, (x) => x.toUpperCase());

/** Whether a global setting of the file is off (rsyslog's default: on). */
const off = (globals: Record<string, string>, key: string) => (globals[key] ?? "").trim().toLowerCase() === "off";

/** Whether rsyslog writes control characters of a message it receives as #ooo, as it does
 * unless escapeControlCharactersOnReceive is off. */
export const escapesControlCharacters = (globals: Record<string, string>) => !off(globals, "escapeControlCharactersOnReceive");

/** A message's text as rsyslog takes it in (parser.c SanitizeMsg): one line break at the end
 * dropped, and each control character (a tab too) written as # and three octal digits, unless
 * the file turns that off; with escape8BitCharactersOnReceive on, each byte above ASCII too. */
export function receivedText(text: string, globals: Record<string, string> = {}): string {
  let t = text;
  if (!off(globals, "dropTrailingLfOnReception") && t.endsWith("\n")) t = t.slice(0, -1);
  const control = escapesControlCharacters(globals);
  const high = (globals.escape8BitCharactersOnReceive ?? "").trim().toLowerCase() === "on";
  if (!control && !high) return t;
  const tab = !off(globals, "escapeControlCharacterTab");
  const prefix = (globals.controlCharacterEscapePrefix ?? "").slice(0, 1) || "#";
  const escaped = (b: number) => `${prefix}${b.toString(8).padStart(3, "0")}`;
  let out = "";
  for (const ch of t) {
    const c = ch.codePointAt(0)!;
    // with control characters not escaped but 8-bit ones escaped, rsyslog drops them
    if (c < 32 && (c !== 9 || tab)) out += control ? escaped(c) : "";
    else if (c > 127 && high) for (const b of utf8.encode(ch)) out += escaped(b);
    else out += ch;
  }
  return out;
}

/** The properties a test message has, as rsyslog fills them: FROMHOST is the address when no
 * name is given (no reverse lookup), lower case when preserveCase is off; HOSTNAME is FROMHOST
 * when the message names no host; the text as rsyslog takes it in (``receivedText``). */
export function messageProperties(m: TestMessage, preserveCase = true, globals: Record<string, string> = {}): Record<string, string> {
  const ip = (m.fromhostIp ?? "").trim();
  let fromhost = (m.fromhost ?? "").trim() || ip;
  if (!preserveCase) fromhost = asciiLower(fromhost);
  const hostname = (m.hostname ?? "").trim() || fromhost;
  const programname = (m.programname ?? "").trim();
  const fac = FACILITIES[facilityName(m.facility)];
  const sev = SEVERITIES[severityName(m.severity)];
  return {
    hostname,
    "fromhost-ip": ip,
    fromhost,
    programname,
    syslogtag: programname ? `${programname}:` : "",
    msg: receivedText(m.msg ?? "", globals),
    "syslogfacility-text": facilityName(m.facility),
    "syslogseverity-text": SEVERITY_NAMES[sev],
    syslogfacility: String(fac),
    syslogseverity: String(sev),
    pri: String(fac * 8 + sev),
  };
}

const PRIORITY_PROPS = new Set(["syslogfacility", "syslogfacility-text", "syslogseverity", "syslogseverity-text", "syslogpriority", "syslogpriority-text", "pri"]);

/** Whether a rule of the file looks at a message's facility or severity (a selector other
 * than *.*, or a comparison on one of them): the tester then asks for them. */
export function usesPriority(config: RsyslogConfig): boolean {
  return config.rules.some((r) => {
    const f = r.filter;
    if (r.disabled || !f) return false;
    if (f.kind === "selector") return !f.all;
    const conds = f.kind === "property" ? [f] : f.conditions ?? [];
    if (conds.some((c) => PRIORITY_PROPS.has((c.property ?? "").toLowerCase().replace(/^\$/, "")))) return true;
    return f.kind === "expression" && !Array.isArray(f.conditions) && /\$(syslog(facility|severity|priority)|pri\b)/i.test(f.text ?? "");
  });
}

/** Whether a selector (*.*, mail.err, *.info;mail.none, kern.=crit, *.!debug) takes a
 * message of this facility and severity; undefined when it names one rsyslog does not know. */
export function selectorMatches(text: string, facility: string, severity: string): boolean | undefined {
  const fac = FACILITIES[facilityName(facility)];
  const sev = SEVERITIES[severityName(severity)];
  let mask = 0;
  for (const sel of text.split(";")) {
    const dot = sel.indexOf(".");
    if (dot < 0) return undefined;
    const names = sel.slice(0, dot).split(",").map((s) => s.trim().toLowerCase());
    let pri = sel.slice(dot + 1).trim().toLowerCase();
    if (names.some((n) => n !== "*" && !(n in FACILITIES))) return undefined;
    const neg = pri.startsWith("!");
    if (neg) pri = pri.slice(1);
    const eq = pri.startsWith("=");
    if (eq) pri = pri.slice(1);
    let bits: number;
    if (pri === "*") bits = 0xff;
    else if (pri === "none") bits = 0;
    else if (pri in SEVERITIES) bits = eq ? 1 << SEVERITIES[pri] : (1 << (SEVERITIES[pri] + 1)) - 1;
    else return undefined;
    if (!names.includes("*") && !names.some((n) => FACILITIES[n] === fac)) continue;
    if (pri === "none") mask = 0;
    else if (neg) mask = (mask || 0xff) & ~bits & 0xff;
    else mask |= bits;
  }
  return (mask & (1 << sev)) !== 0;
}

// --- evaluating filters -----------------------------------------------------------------------

/** A filter's result for one message: true, false, or undefined (the tester cannot tell) with why. */
interface Verdict { result: boolean | undefined; why?: string }

function conditionMatches(c: RsyslogCondition, props: Record<string, string>, budget: RegexBudget): Verdict {
  const name = (c.property ?? "").toLowerCase();
  const prop = ALIASES[name] ?? name;
  if (!(prop in props)) return { result: undefined, why: `it tests ${c.property ?? "a property"}, which the tester does not fill in` };
  if (c.evaluable === false) return { result: undefined, why: c.tooComplex ? "its regex is too complex to check here" : "it was not kept exactly as written" };
  const op = c.operator ?? "";
  if (op !== "isempty" && c.value === undefined) return { result: undefined, why: "what it compares with is left out of this catalog" };
  let value = props[prop];
  let want = c.value ?? "";
  if (c.ignoreCase) {
    value = asciiLower(value);
    want = asciiLower(want);
  }
  let r: boolean;
  if (op === "isequal") r = value === want;
  else if (op === "contains") r = value.includes(want);
  else if (op === "startswith") r = value.startsWith(want);
  else if (op === "endswith") r = value.endsWith(want);
  else if (op === "isempty") r = value === "";
  else if (op === "regex" || op === "ereregex") {
    if (typeof c.pattern !== "string") {
      return { result: undefined, why: c.tooComplex ? "its regex is too complex to check here" : "its regex could not be converted for checking" };
    }
    // Never JavaScript's RegExp: it backtracks, and a pattern like ^(a+)+$ would freeze the page.
    const re = compileRegex(c.pattern, "posix", !!c.ignoreCase);
    if (!re) return { result: undefined, why: "its regex could not be checked here" };
    const hit = regexTest(re, props[prop], budget);
    if (hit === undefined) return { result: undefined, why: "checking its regex on this message would take too long here" };
    r = hit;
  } else return { result: undefined, why: `the tester does not know the comparison ${op || "used"}` };
  return { result: r !== !!c.negate };
}

function filterMatches(f: RsyslogFilter | null | undefined, props: Record<string, string>, facility: string, severity: string, budget: RegexBudget): Verdict {
  if (!f) return { result: true };
  if (f.kind === "selector") {
    if (f.all) return { result: true };
    const r = selectorMatches(f.text ?? "", facility, severity);
    return r === undefined ? { result: undefined, why: "its selector names a facility or severity rsyslog does not know" } : { result: r };
  }
  if (f.kind === "property") return conditionMatches(f, props, budget);
  if (f.kind === "expression") {
    if (f.evaluable === false || !Array.isArray(f.conditions)) return { result: undefined, why: "its expression is more than the tester evaluates" };
    const any = f.match === "any";
    let unknown: string | undefined;
    for (const c of f.conditions) {
      if ((c.property ?? "").startsWith("$")) { unknown ??= `it tests the variable ${c.property}`; continue; }
      const v = conditionMatches(c, props, budget);
      if (v.result === undefined) unknown ??= v.why;
      else if (v.result === any) return { result: any };
    }
    return unknown ? { result: undefined, why: unknown } : { result: !any };
  }
  return { result: undefined, why: "the tester does not know this kind of filter" };
}

// --- template paths ------------------------------------------------------------------------

const pad = (n: number, w = 2) => String(n).padStart(w, "0");
const MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/** A time's fields, in local time or UTC. */
function timeFields(now: Date, utc: boolean) {
  return {
    y: utc ? now.getUTCFullYear() : now.getFullYear(),
    mo: (utc ? now.getUTCMonth() : now.getMonth()) + 1,
    d: utc ? now.getUTCDate() : now.getDate(),
    h: utc ? now.getUTCHours() : now.getHours(),
    mi: utc ? now.getUTCMinutes() : now.getMinutes(),
    s: utc ? now.getUTCSeconds() : now.getSeconds(),
    wday: utc ? now.getUTCDay() : now.getDay(),
    // Minutes east of UTC.
    off: utc ? 0 : -now.getTimezoneOffset(),
  };
}

/** rsyslog's time properties ($year, $hour, $now...) at a given time, local or -utc. */
function timeProperty(name: string, now: Date): string | undefined {
  const utc = name.endsWith("-utc");
  const { y, mo, d, h, mi, wday } = timeFields(now, utc);
  switch (utc ? name.slice(0, -4) : name) {
    case "$year": return String(y);
    case "$month": return pad(mo);
    case "$day": return pad(d);
    case "$hour": return pad(h);
    case "$minute": return pad(mi);
    case "$hhour": return pad(Math.floor(mi / 30));
    case "$qhour": return pad(Math.floor(mi / 15));
    case "$now": return `${y}-${pad(mo)}-${pad(d)}`;
    case "$wday": return String(wday);
    default: return undefined;
  }
}

/** timereported and timegenerated (the reception time here) as a date option formats them, in
 * local time unless date-utc; with no date option, rsyslog's default (Dec 14 09:05:00).
 * Undefined for an option the tester does not know. */
function dateOption(options: string[], now: Date): string | undefined {
  const utc = options.includes("date-utc");
  const t = timeFields(now, utc);
  const micro = pad(now.getMilliseconds() * 1000, 6);
  const sign = t.off < 0 ? "-" : "+";
  const offH = pad(Math.floor(Math.abs(t.off) / 60)), offM = pad(Math.abs(t.off) % 60);
  const start = Date.UTC(t.y, 0, 1);
  const ordinal = Math.round((Date.UTC(t.y, t.mo - 1, t.d) - start) / 86_400_000) + 1;
  const option = options.find((o) => o.startsWith("date-") && o !== "date-utc");
  switch (option) {
    case undefined: case "date-rfc3164": return `${MONTH_NAMES[t.mo - 1]} ${String(t.d).padStart(2, " ")} ${pad(t.h)}:${pad(t.mi)}:${pad(t.s)}`;
    case "date-rfc3164-buggyday": return `${MONTH_NAMES[t.mo - 1]} ${pad(t.d)} ${pad(t.h)}:${pad(t.mi)}:${pad(t.s)}`;
    case "date-rfc3339": return `${t.y}-${pad(t.mo)}-${pad(t.d)}T${pad(t.h)}:${pad(t.mi)}:${pad(t.s)}.${micro}${utc ? "Z" : `${sign}${offH}:${offM}`}`;
    case "date-mysql": return `${t.y}${pad(t.mo)}${pad(t.d)}${pad(t.h)}${pad(t.mi)}${pad(t.s)}`;
    case "date-pgsql": return `${t.y}-${pad(t.mo)}-${pad(t.d)} ${pad(t.h)}:${pad(t.mi)}:${pad(t.s)}`;
    case "date-unixtimestamp": return String(Math.floor(now.getTime() / 1000));
    case "date-subseconds": return micro;
    case "date-year": return String(t.y);
    case "date-month": return pad(t.mo);
    case "date-day": return pad(t.d);
    case "date-hour": return pad(t.h);
    case "date-minute": return pad(t.mi);
    case "date-second": return pad(t.s);
    case "date-wday": return String(t.wday);
    case "date-wdayname": return DAY_NAMES[t.wday];
    case "date-ordinal": return pad(ordinal, 3);
    case "date-tzoffshour": return offH;
    case "date-tzoffsmin": return offM;
    case "date-tzoffsdirection": return sign;
    default: return undefined;
  }
}

const NOMATCH: Record<string, (whole: string) => string> = {
  DFLT: () => "**NO MATCH**", BLANK: () => "", ZERO: () => "0", FIELD: (whole) => whole,
};

/** Field ``n`` (1-based) of a value cut at a delimiter, as rsyslog's F,<delimiter code>: at
 * that byte of the value's UTF-8 bytes. */
function field(value: string, delim: number, n: number): string | undefined {
  if (delim < 0x80) {
    const fields = value.split(String.fromCharCode(delim));
    return n >= 1 && n <= fields.length ? fields[n - 1] : undefined;
  }
  const bytes = utf8.encode(value);
  let start = 0, nr = 1;
  for (let i = 0; i <= bytes.length; i++) {
    if (i < bytes.length && bytes[i] !== (delim & 0xff)) continue;
    if (nr === n) return fromUtf8.decode(bytes.subarray(start, i));
    nr++;
    start = i + 1;
  }
  return undefined;
}

/** The most blanks fixed-width pads a value with here (rsyslog pads to the to-position, which
 * for $ is ten million). */
const MAX_FIXED_WIDTH = 1024;

/** A value cut to bytes ``from`` to ``to`` of its UTF-8 bytes as rsyslog does (msg.c: 1-based;
 * $ the end; with pos-end-relative counted from the end; nothing from past the end; fixed-width
 * pads with blanks, here to ``MAX_FIXED_WIDTH`` at most). A cut inside a character leaves part
 * of it, as rsyslog writes it. */
function cut(v: string, from: number, to: number, endRelative: boolean, fixed: boolean): string {
  const bytes = utf8.encode(v);
  const len = bytes.length;
  // rsyslog swaps a to-position before the from-position when it reads the template (one
  // counted from the end, negative, is left as it is)
  let a = from, b = to;
  if (endRelative ? b > a : b >= 0 && b < a) [a, b] = [b, a];
  if (endRelative) {
    a = len < a ? 0 : len - a;
    b = len < b ? 0 : len - b;
  } else {
    if (a > 0) a--;
    if (b > 0) b--;
    else if (b < 0) b = b < 1 - len ? 0 : len - 1 + b;
  }
  if (a >= len) return "";
  if (a === 0 && b >= len && !fixed) return v;
  if (b >= len && !fixed) b = len - 1;
  const count = Math.min(b >= a ? b - a + 1 : 0, MAX_FIXED_WIDTH);
  const end = Math.min(len, a + count);
  const text = fromUtf8.decode(bytes.subarray(a, end));
  return fixed ? text + " ".repeat(count - (end - a)) : text;
}

/** A path (or any template text) filled in for a message: each property's value, the time
 * properties at ``now``. What it cannot fill in shows as %name% and is listed in ``missing``;
 * what it may fill in otherwise than rsyslog is listed in ``approximate``. Its regexes share
 * ``budget`` (with the other searches of one message, say). */
export function renderTemplate(
  parts: TemplatePart[], props: Record<string, string>, now: Date, budget: RegexBudget = regexBudget(),
): { text: string; missing: string[]; approximate: string[] } {
  let text = "";
  const missing: string[] = [];
  const approximate: string[] = [];
  for (const p of parts) {
    if (typeof p.text === "string") { text += p.text; continue; }
    const name = (p.property ?? "").toLowerCase();
    const options = (p.options ?? "").split(",").map((o) => o.trim().toLowerCase()).filter(Boolean);
    let v: string | undefined = timeProperty(name, now);
    if (v === undefined && (name === "timereported" || name === "timegenerated" || name === "timestamp")) {
      v = dateOption(options, now);
      if (v === undefined) {
        missing.push(`%${p.property}:${options.join(",")}% (the tester does not know that date format)`);
        text += `%${p.property ?? ""}%`;
        continue;
      }
    }
    if (v === undefined) v = props[ALIASES[name] ?? name];
    if (v === undefined) {
      missing.push(`%${p.property}% (the tester does not fill it in)`);
      text += `%${p.property ?? ""}%`;
      continue;
    }
    const fieldCut = /^F(?:,(\d+))?$/.exec(p.from ?? "");
    if (fieldCut && /^\d+$/.test(p.to ?? "")) {
      v = field(v, Number(fieldCut[1] ?? 9), Number(p.to)) ?? "**FIELD NOT FOUND**";
    } else if (p.regex) {
      const rx = p.regex;
      if (typeof rx.pattern !== "string") {
        missing.push(`the regex on %${p.property}% (${rx.tooComplex ? "too complex to run here" : "left out of this catalog"})`);
        text += `%${p.property}:R%`;
        continue;
      }
      const re = compileRegex(rx.pattern, "posix");
      if (!re) {
        missing.push(`the regex on %${p.property}% (it could not be run here)`);
        text += `%${p.property}:R%`;
        continue;
      }
      // As rsyslog: match number N is searched for behind the end of the one before.
      const m = regexExecNth(re, v, rx.match ?? 0, budget);
      if (m === undefined) {
        missing.push(`the regex on %${p.property}% (running it on this value would take too long here)`);
        text += `%${p.property}:R%`;
        continue;
      }
      const submatch = rx.submatch ?? 0;
      if (m && submatch > 0 && re.repeatedGroups.has(submatch)) {
        approximate.push(`%${p.property}:R% (its group is in a repeat, and rsyslog may take another round of it)`);
      }
      // A match whose group took no part gives an empty value in rsyslog (msg.c), whatever the
      // no-match setting says.
      v = m ? m.groups[submatch] ?? "" : (NOMATCH[rx.nomatch ?? "DFLT"] ?? NOMATCH.DFLT)(v);
    } else if (p.from !== undefined || p.to !== undefined) {
      const from = /^\d+$/.test(p.from ?? "") ? Number(p.from) : p.from === undefined ? 0 : NaN;
      const to = p.to === "$" ? Number.MAX_SAFE_INTEGER : /^-?\d+$/.test(p.to ?? "") ? Number(p.to) : p.to === undefined ? 0 : NaN;
      const fixed = options.includes("fixed-width");
      if (Number.isNaN(from) || Number.isNaN(to)) missing.push(`the cut ${p.from ?? ""}:${p.to ?? ""} on %${p.property}% (the tester does not apply it)`);
      else if (from !== 0 || to !== 0) {
        if (fixed && Math.abs(to - from) >= MAX_FIXED_WIDTH) {
          missing.push(`the blanks fixed-width adds to %${p.property}% past ${MAX_FIXED_WIDTH.toLocaleString()} characters`);
        }
        v = cut(v, from, to, options.includes("pos-end-relative"), fixed);
      }
    }
    if (options.includes("sp-if-no-1st-sp") && v) v = v.startsWith(" ") ? "" : " ";
    if (options.includes("lowercase")) v = asciiLower(v);
    if (options.includes("uppercase")) v = asciiUpper(v);
    const drop = p.secpath === "drop" || options.includes("secpath-drop");
    if (drop || p.secpath === "replace" || options.includes("secpath-replace")) {
      v = v.replace(/\//g, drop ? "" : "_");
      if (v === "" || v === ".") v = "_";
      else if (v === "..") v = "_.";
    }
    if (options.includes("drop-last-lf") && v.endsWith("\n")) v = v.slice(0, -1);
    text += v;
  }
  return { text, missing, approximate };
}

// --- running a message through the rules ---------------------------------------------------

export interface Write {
  kind: "file" | "dynafile" | "forward" | "other";
  /** The destination key (``destinationId`` makes its object id). */
  destination?: string;
  template?: string;
  /** The file it writes, filled in for this message. */
  path?: string;
  /** What else it does: a forward target, a module. */
  text?: string;
  /** What could not be filled in. */
  missing: string[];
  /** What may be filled in otherwise than rsyslog does. */
  approximate?: string[];
  /** Why rsyslog turns this action off (it writes nothing). */
  off?: string;
}

export interface RuleStep {
  rule: RsyslogRule;
  result: "match" | "no" | "unknown";
  /** Why the tester cannot tell (result "unknown"). */
  why?: string;
  /** What it does with the message (result "match"). */
  writes: Write[];
  /** It stopped the message (a stop or discard after its writes). */
  stops: boolean;
  /** The ruleset it is in, when a call took the message there. */
  calledFrom?: number;
}

export interface Evaluation {
  /** The ruleset the message started in. */
  ruleset: string;
  /** Each enabled rule reached, in order (a stop ends the list). */
  steps: RuleStep[];
  matched: RuleStep[];
  /** The rule that stopped the message, if one did. */
  stoppedBy?: RuleStep;
  /** Rules the tester could not tell about, taken as not matching. */
  unknown: RuleStep[];
  /** Of those, the ones reached before the stop (or all, when nothing stopped it): any of them
   * may take the message, or stop it, first. */
  unknownBefore: RuleStep[];
  /** Commented-out rules, never run. */
  disabled: number;
  /** Rules rsyslog turns off (a compare operation it does not know), never run. */
  refused: number;
}

const MAX_CALL_DEPTH = 8;
/** Rules looked at for one message at most (calls can repeat a ruleset). */
const MAX_STEPS = 20_000;
/** Regex work for one message, shared by every rule and path it is run through. */
const MESSAGE_BUDGET = 4 * DEFAULT_BUDGET;
/** rsyslog compares ruleset names without regard to case. */
const rulesetKey = (name: string) => name.toLowerCase();

/** The rulesets messages can arrive at: those listeners pass messages to (the default one for
 * a listener that names none), then those with rules; the default one when there is neither.
 * Names that differ only in case are one ruleset (the first spelling is shown). */
export function rulesetsOf(config: RsyslogConfig): string[] {
  const out: string[] = [];
  const add = (n: string) => { if (!out.some((x) => rulesetKey(x) === rulesetKey(n))) out.push(n); };
  for (const l of config.listeners) add(l.ruleset || DEFAULT_RULESET);
  const withRules = [...config.rules].filter((r) => !r.disabled).sort((a, b) => a.order - b.order);
  for (const r of withRules) add(r.ruleset || DEFAULT_RULESET);
  if (!out.length) out.push(DEFAULT_RULESET);
  return out;
}

/** The template a rule on ``line`` finds by ``name``, as rsyslog does: by its exact name, and
 * only one defined before the rule (in this file, or in another file read). */
function templateFor(config: RsyslogConfig, name: string, line: number, others: readonly RsyslogTemplate[]): { t?: RsyslogTemplate; off?: string } {
  const own = config.templates.find((t) => !t.disabled && t.name === name);
  if (own) {
    if (own.line !== undefined && own.line > line) return { off: `rsyslog turns this action off: template ${name} is defined only further down (line ${own.line})` };
    return { t: own };
  }
  const other = others.find((t) => !t.disabled && t.name === name);
  if (other) return { t: other };
  const spaced = config.templates.find((t) => !t.disabled && t.name.trimEnd() === name);
  if (spaced) return { off: `rsyslog turns this action off: the template on line ${spaced.line ?? "?"} is named "${spaced.name}", with a blank` };
  return { off: `rsyslog turns this action off: no file read defines template ${name}` };
}

function writeOf(a: RsyslogAction, rule: RsyslogRule, config: RsyslogConfig, others: readonly RsyslogTemplate[], props: Record<string, string>, now: Date, budget: RegexBudget): Write {
  const format = a.format && !a.format.startsWith("RSYSLOG_") ? templateFor(config, a.format, rule.line, others).off : undefined;
  if (a.type === "dynafile") {
    const found = templateFor(config, a.template ?? "", rule.line, others);
    const off = found.off ?? format;
    if (!found.t || off) return { kind: "dynafile", destination: a.destination, template: a.template, path: `?${a.template ?? ""}`, missing: [], off };
    const r = renderTemplate(found.t.parts ?? [], props, now, budget);
    return { kind: "dynafile", destination: a.destination, template: a.template, path: r.text, missing: r.missing, approximate: r.approximate };
  }
  if (a.type === "file") return { kind: "file", destination: a.destination, path: a.path, missing: [], off: format };
  if (a.type === "forward") {
    const to = a.target ? `${a.target}${a.port ? `:${a.port}` : ""}` : "a server left out of this catalog";
    return { kind: "forward", destination: a.destination, text: `forwards over ${(a.protocol ?? "udp").toUpperCase()} to ${to}`, missing: [], off: format };
  }
  return { kind: "other", text: a.module ? `hands it to ${a.module}` : a.type, missing: [] };
}

/**
 * Run a message through a configuration's rules as rsyslog does: the rules of the ruleset it
 * arrives at, in order; each whose filter matches runs its actions; a stop (or discard) ends
 * it. A call runs the other ruleset's rules there and then (a stop in it ends the message too,
 * unless that ruleset has a queue of its own). Ruleset names are compared without regard to
 * case. Commented-out rules, and rules rsyslog turns off, never run. A rule the tester cannot
 * tell about (a value left out, a property it does not fill in, an expression it does not
 * evaluate) is taken as not matching, and listed. ``templates``: those of the other files the
 * build read, which rsyslog also finds.
 */
export function evaluate(
  config: RsyslogConfig,
  message: TestMessage,
  options: { ruleset?: string; now?: Date; templates?: readonly RsyslogTemplate[] } = {},
): Evaluation {
  const props = messageProperties(message, !off(config.globals, "preserveCase"), config.globals);
  const budget = regexBudget(MESSAGE_BUDGET);
  const facility = facilityName(message.facility);
  const severity = severityName(message.severity);
  const now = options.now ?? new Date();
  const others = options.templates ?? [];
  const byRuleset = new Map<string, RsyslogRule[]>();
  let disabled = 0;
  let refused = 0;
  for (const r of config.rules) {
    if (r.refused) { refused++; continue; }
    if (r.disabled) { disabled++; continue; }
    const key = rulesetKey(r.ruleset || DEFAULT_RULESET);
    const l = byRuleset.get(key);
    if (l) l.push(r); else byRuleset.set(key, [r]);
  }
  for (const l of byRuleset.values()) l.sort((a, b) => a.order - b.order);
  const queued = new Set(config.rulesets.filter((r) => r.queue).map((r) => rulesetKey(r.name)));
  const start = options.ruleset ?? rulesetsOf(config)[0];
  const steps: RuleStep[] = [];

  const run = (name: string, depth: number, calledFrom?: number): RuleStep | undefined => {
    for (const rule of byRuleset.get(rulesetKey(name)) ?? []) {
      if (steps.length >= MAX_STEPS) return undefined;
      const v = filterMatches(rule.filter, props, facility, severity, budget);
      if (v.result !== true) {
        steps.push({ rule, result: v.result === false ? "no" : "unknown", why: v.why, writes: [], stops: false, calledFrom });
        continue;
      }
      const step: RuleStep = { rule, result: "match", writes: [], stops: false, calledFrom };
      steps.push(step);
      for (const a of rule.actions ?? []) {
        if (a.dead) continue;
        if (a.type === "stop" || a.type === "discard") { step.stops = true; break; }
        if (a.type === "call") {
          if (!a.ruleset || depth >= MAX_CALL_DEPTH) continue;
          const stopped = run(a.ruleset, depth + 1, rule.line);
          if (stopped && !queued.has(rulesetKey(a.ruleset))) return stopped;
          continue;
        }
        step.writes.push(writeOf(a, rule, config, others, props, now, budget));
      }
      if (step.stops) return step;
    }
    return undefined;
  };
  const stoppedBy = run(start, 0);
  const unknown = steps.filter((s) => s.result === "unknown");
  const stopAt = stoppedBy ? steps.indexOf(stoppedBy) : steps.length;
  return {
    ruleset: start,
    steps,
    matched: steps.filter((s) => s.result === "match"),
    stoppedBy,
    unknown,
    unknownBefore: steps.slice(0, stopAt).filter((s) => s.result === "unknown"),
    disabled,
    refused,
  };
}

// --- destinations and the inputs that read them ----------------------------------------------

/** A destination's path, folder by folder (after the leading /): each property as %NAME%, and
 * whether the folder holds the sender's name. */
export function pathSegments(parts: TemplatePart[]): { text: string; host: boolean }[] {
  const segs: { text: string; host: boolean }[] = [{ text: "", host: false }];
  for (const p of parts) {
    if (typeof p.text === "string") {
      const pieces = p.text.split("/");
      pieces.forEach((piece, i) => {
        if (i > 0) segs.push({ text: "", host: false });
        segs[segs.length - 1].text += piece;
      });
    } else {
      const last = segs[segs.length - 1];
      last.text += `%${(p.property ?? "").toUpperCase()}%`;
      if (p.host) last.host = true;
    }
  }
  // A path starts with "/": its first (empty) piece is not a folder.
  return segs[0].text === "" ? segs.slice(1) : segs;
}

/** What the build's sample paths put for each property (rsyslog.SAMPLE_TOKENS). */
const SAMPLE_TOKENS: Record<string, string> = {
  hostname: "h0st", source: "h0st", fromhost: "h0st", "fromhost-ip": "h0st",
  $year: "2026", $month: "01", $day: "02", $hour: "03", $hhour: "00", $qhour: "00", $minute: "04", $wday: "5",
  $now: "2026-01-02", programname: "app", syslogtag: "app", "app-name": "app",
};
/** Real-looking sender names for the folder named after the sender (rsyslog._HOST_VALUES). */
const HOST_VALUES: Record<string, string[]> = {
  "fromhost-ip": ["10.1.2.3"],
  hostname: ["fw01", "fw01.example.com", "10.1.2.3"],
  fromhost: ["fw01", "fw01.example.com", "10.1.2.3"],
};

const token = (property: string | undefined) => {
  const name = (property ?? "").toLowerCase();
  return (SAMPLE_TOKENS[name] ?? SAMPLE_TOKENS[name.replace(/-utc$/, "")] ?? "x").replace(/\//g, "_");
};

/** A path a destination could write, as the build's sample_path makes it: the sender's name
 * as "h0st", times and other properties as fixed words.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function samplePath(parts: TemplatePart[]): string {
  return parts.map((p) => (typeof p.text === "string" ? p.text : p.host ? "h0st" : token(p.property))).join("");
}

/** Paths a destination could write with a real-looking sender name where the path holds it:
 * the path, and where the name starts and ends in it: in the host folder first, then each
 * place it is written again (the build's host_samples). */
export function hostSamples(dest: RsyslogDestination): { path: string; spans: [number, number][] }[] {
  if (dest.kind === "forward" || !dest.pathParts.some((p) => p.host)) return [];
  return (HOST_VALUES[dest.hostProperty ?? ""] ?? ["fw01"]).map((value) => {
    let path = "";
    const spans: [number, number][] = [];
    for (const p of dest.pathParts) {
      if (typeof p.text === "string") path += p.text;
      else if (p.host || p.sameHost) {
        const span: [number, number] = [path.length, path.length + value.length];
        if (p.host) spans.unshift(span); else spans.push(span);
        path += value;
      } else path += token(p.property);
    }
    return { path, spans };
  });
}

const ADDRESS = /^(?:[0-9.]+|[0-9A-Fa-f:]+)$/;
const GROUP_KINDS = /^(?:[:=!]|<[=!]|P?<[A-Za-z_]|'[A-Za-z_])/;
const COUNT = /^\{(\d*)(,(\d*))?\}/;

/** Whether a host_regex keeps to what PCRE (Splunk), Python's re (the build's check) and this
 * page's matcher all read the same way, as the build's _shared_pcre decides: no back
 * reference, inline flag other than a leading (?i), POSIX class in brackets, {,n} and the like. */
export function sharedPcre(pattern: string): boolean {
  let i = 0;
  const n = pattern.length;
  while (pattern.startsWith("(?i)", i)) i += 4;
  let inClass = false, classStart = 0;
  while (i < n) {
    const c = pattern[i];
    if (c === "\\") {
      const cp = pattern.codePointAt(i + 1);
      const nxt = cp === undefined ? "" : String.fromCodePoint(cp);
      if (/^[\p{L}\p{N}]$/u.test(nxt)) {
        if (!"dDwWsSbntrfvxu0".includes(nxt) && (inClass || !"BAZz".includes(nxt))) return false;
        if (nxt === "0" && /^\p{Nd}$/u.test(pattern[i + 2] ?? "")) return false;
      }
      i += 1 + Math.max(1, nxt.length);
      continue;
    }
    if (inClass) {
      if (c === "]" && i > classStart) inClass = false;
      else if (c === "[" && /[:=.]/.test(pattern[i + 1] ?? "")) return false;
      i++;
      continue;
    }
    if (c === "[") {
      inClass = true;
      i += pattern[i + 1] === "^" ? 2 : 1;
      classStart = i; // a "]" here is one of the characters
      continue;
    }
    if (c === "(" && pattern[i + 1] === "?" && !GROUP_KINDS.test(pattern.slice(i + 2, i + 5))) return false;
    if ("*+?}".includes(c) && pattern[i + 1] === "+") return false; // possessive
    if (c === "{") {
      const m = COUNT.exec(pattern.slice(i));
      if (m) {
        const [, low, comma, high] = m;
        // {,n} and {,}: a count to Python, the text itself to PCRE before 10.43
        if ((!low && comma) || [low, high].some((x) => x && Number(x) > 1000)) return false;
      }
    }
    i++;
  }
  return true;
}

/** Whether a host_regex's first group is the sender's name in a path the destination writes:
 * all of it, or a full name up to a dot (its short name), where the path holds the name, as the
 * build's check decides. Undefined when it cannot tell: a pattern it does not run, one PCRE
 * and Python read differently, a first group inside a look-around, or one that would take too
 * long. Never JavaScript's RegExp: it backtracks, and a catalog's pattern could freeze the page. */
export function regexTakesHost(pattern: string, dest: RsyslogDestination): boolean | undefined {
  if (!sharedPcre(pattern)) return undefined;
  const re = compileRegex(pattern, "perl");
  if (!re || re.lookGroups.has(1)) return undefined;
  if (re.groups < 1) return false;
  for (const { path, spans } of hostSamples(dest)) {
    const m = regexExec(re, path);
    if (m === undefined) return undefined;
    if (!m) continue;
    const [a, b] = m.spans[1];
    for (const [start, end] of spans) {
      if (a !== start || !(start < b && b <= end)) continue;
      if (b === end || (path[b] === "." && !ADDRESS.test(path.slice(start, end)))) return true;
    }
  }
  return false;
}

export type HostVerdict = "right" | "wrong" | "unset" | "fromEvent" | "unknown";

/** Whether a Splunk input that reads a destination's files gives the events the sender's name
 * as host (as the build's rsyslogHostSegment check): its host_segment is the sender's folder,
 * or its host_regex captures the name (the only way when the name is part of a folder or file
 * name); fine either way when its sourcetype takes the host from the event (``fromEvent``:
 * syslog, or an index-time rule that sets the host). */
export function hostVerdict(input: Entity, dest: RsyslogDestination, fromEvent: ReadonlySet<string>): { verdict: HostVerdict; setting: string } {
  const p = (input.properties ?? {}) as Record<string, unknown>;
  const seg = p.hostSegment;
  const rx = p.hostRegex;
  const hasSeg = (typeof seg === "string" || typeof seg === "number") && String(seg) !== "";
  const hasRx = typeof rx === "string" && rx !== "";
  const setting = hasSeg ? `host_segment = ${String(seg)}` : hasRx ? `host_regex = ${rx}` : "neither";
  if (typeof p.sourcetype === "string" && fromEvent.has(p.sourcetype)) return { verdict: "fromEvent", setting };
  const want = dest.hostSegment;
  const inName = !want && dest.pathParts.some((x) => x.host);
  if (!want && !inName) return { verdict: "unknown", setting };
  if (hasSeg) return { verdict: !inName && Number(String(seg).trim()) === want ? "right" : "wrong", setting };
  if (hasRx) {
    const takes = regexTakesHost(rx, dest);
    return { verdict: takes === undefined ? "unknown" : takes ? "right" : "wrong", setting };
  }
  return { verdict: "unset", setting };
}

/** The sourcetypes whose events carry their own host (syslog, and those with an index-time
 * rule that sets the host): an input reading rsyslog's files under one of them gets the
 * sender's name whatever its host_segment says. */
export function hostFromEvent(sourcetypes: Iterable<Entity>): Set<string> {
  const out = new Set(["syslog"]);
  for (const st of sourcetypes) {
    const rules = (st.properties as { indexTime?: unknown } | undefined)?.indexTime;
    if (Array.isArray(rules) && rules.some((r) => !!r && typeof r === "object" && Array.isArray((r as { actions?: unknown }).actions) && ((r as { actions: unknown[] }).actions).includes("setHost"))) out.add(st.name);
  }
  return out;
}
