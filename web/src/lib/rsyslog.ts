/**
 * rsyslog configurations as the optional rsyslog build part stores them (rsyslogConfig and
 * rsyslogDestination objects, see ingestion/src/delvecat_ingest/rsyslog.py), and a tester
 * that runs a message through a configuration's rules as rsyslog does: in order, each rule
 * whose filter matches acts, until one stops. Pure functions (the panel and the tests
 * share them).
 */
import type { Entity } from "../generated/catalog";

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
  /** A commented-out rule: shown, never run. */
  disabled?: boolean;
  destination?: string;
  /** ok, shadowed, partlyShadowed or disabled. */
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

/** An rsyslogConfig object's properties, with every list there (a shared catalog may lack some). */
export function configOf(e: Entity): RsyslogConfig {
  const p = record<unknown>(e.properties);
  return {
    path: str(p.path) ?? e.name,
    lines: typeof p.lines === "number" ? p.lines : undefined,
    listeners: list<RsyslogListener>(p.listeners),
    globals: record<string>(p.globals),
    globalLines: record<number>(p.globalLines),
    modules: list<string>(p.modules).filter((m) => typeof m === "string"),
    rulesets: list<{ name: string; queue?: boolean; line?: number }>(p.rulesets).filter((r) => typeof r.name === "string"),
    templates: list<RsyslogTemplate>(p.templates).filter((t) => typeof t.name === "string"),
    rules: list<RsyslogRule>(p.rules).filter((r) => typeof r === "object"),
    includes: list<string>(p.includes).filter((x) => typeof x === "string"),
    unparsed: typeof p.unparsed === "number" ? p.unparsed : 0,
    unparsedLines: list<number>(p.unparsedLines).filter((x) => typeof x === "number"),
    rulesetAtEnd: str(p.rulesetAtEnd),
    lint: list<RsyslogNote>(p.lint).filter((x) => typeof x.message === "string"),
    notes: list<RsyslogNote>(p.notes).filter((x) => typeof x.message === "string"),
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
    pathParts: list<TemplatePart>(p.pathParts).filter((x) => typeof x === "object"),
    globPath: str(p.globPath),
    directory: str(p.directory),
    hostProperty: str(p.hostProperty),
    hostSegment: typeof p.hostSegment === "number" ? p.hostSegment : undefined,
    dynamic: list<string>(p.dynamic).filter((x) => typeof x === "string"),
    rules: list<RsyslogRule>(p.rules).filter((r) => typeof r === "object"),
    catchAll: p.catchAll === true,
    lint: list<RsyslogNote>(p.lint).filter((x) => typeof x.message === "string"),
    notes: list<RsyslogNote>(p.notes).filter((x) => typeof x.message === "string"),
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
  /** For selector rules: a facility name (user when not given, as rsyslog takes a message
   * with no priority). */
  facility?: string;
  /** For selector rules: a severity name (notice when not given). */
  severity?: string;
}

const ALIASES: Record<string, string> = { source: "hostname", "app-name": "programname" };

/** The properties a test message has, as rsyslog fills them: FROMHOST is the address when no
 * name is given (no reverse lookup), lower case when preserveCase is off; HOSTNAME is FROMHOST
 * when the message names no host. */
export function messageProperties(m: TestMessage, preserveCase = true): Record<string, string> {
  const ip = (m.fromhostIp ?? "").trim();
  let fromhost = (m.fromhost ?? "").trim() || ip;
  if (!preserveCase) fromhost = fromhost.toLowerCase();
  const hostname = (m.hostname ?? "").trim() || fromhost;
  const programname = (m.programname ?? "").trim();
  return {
    hostname,
    "fromhost-ip": ip,
    fromhost,
    programname,
    syslogtag: programname ? `${programname}:` : "",
    msg: m.msg ?? "",
    "syslogfacility-text": facilityName(m.facility),
    "syslogseverity-text": severityName(m.severity),
  };
}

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

const regexCache = new Map<string, RegExp | null>();
/** A converted pattern as a RegExp, or null when JavaScript refuses it. */
function compiled(pattern: string, flags: string): RegExp | null {
  const key = `${flags}/${pattern}`;
  let r = regexCache.get(key);
  if (r === undefined) {
    try {
      r = new RegExp(pattern, flags);
    } catch {
      r = null;
    }
    if (regexCache.size > 2000) regexCache.clear();
    regexCache.set(key, r);
  }
  if (r) r.lastIndex = 0;
  return r;
}

function conditionMatches(c: RsyslogCondition, props: Record<string, string>): Verdict {
  const name = (c.property ?? "").toLowerCase();
  const prop = ALIASES[name] ?? name;
  if (!(prop in props)) return { result: undefined, why: `it tests ${c.property ?? "a property"}, which the tester does not fill in` };
  if (c.evaluable === false) return { result: undefined, why: c.tooComplex ? "its regex is too complex to check here" : "it was not kept exactly as written" };
  const op = c.operator ?? "";
  if (op !== "isempty" && c.value === undefined) return { result: undefined, why: "what it compares with is left out of this catalog" };
  let value = props[prop];
  let want = c.value ?? "";
  if (c.ignoreCase) {
    value = value.toLowerCase();
    want = want.toLowerCase();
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
    const re = compiled(c.pattern, c.ignoreCase ? "i" : "");
    if (!re) return { result: undefined, why: "its regex could not be checked here" };
    r = re.test(props[prop]);
  } else return { result: undefined, why: `the tester does not know the comparison ${op || "used"}` };
  return { result: r !== !!c.negate };
}

function filterMatches(f: RsyslogFilter | null | undefined, props: Record<string, string>, facility: string, severity: string): Verdict {
  if (!f) return { result: true };
  if (f.kind === "selector") {
    if (f.all) return { result: true };
    const r = selectorMatches(f.text ?? "", facility, severity);
    return r === undefined ? { result: undefined, why: "its selector names a facility or severity rsyslog does not know" } : { result: r };
  }
  if (f.kind === "property") return conditionMatches(f, props);
  if (f.kind === "expression") {
    if (f.evaluable === false || !Array.isArray(f.conditions)) return { result: undefined, why: "its expression is more than the tester evaluates" };
    const any = f.match === "any";
    let unknown: string | undefined;
    for (const c of f.conditions) {
      if ((c.property ?? "").startsWith("$")) { unknown ??= `it tests the variable ${c.property}`; continue; }
      const v = conditionMatches(c, props);
      if (v.result === undefined) unknown ??= v.why;
      else if (v.result === any) return { result: any };
    }
    return unknown ? { result: undefined, why: unknown } : { result: !any };
  }
  return { result: undefined, why: "the tester does not know this kind of filter" };
}

// --- template paths ------------------------------------------------------------------------

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** rsyslog's time properties ($year, $hour, $now...) at a given time, local or -utc. */
function timeProperty(name: string, now: Date): string | undefined {
  const utc = name.endsWith("-utc");
  const n = utc ? name.slice(0, -4) : name;
  const y = utc ? now.getUTCFullYear() : now.getFullYear();
  const mo = (utc ? now.getUTCMonth() : now.getMonth()) + 1;
  const d = utc ? now.getUTCDate() : now.getDate();
  const h = utc ? now.getUTCHours() : now.getHours();
  const mi = utc ? now.getUTCMinutes() : now.getMinutes();
  switch (n) {
    case "$year": return String(y);
    case "$month": return pad(mo);
    case "$day": return pad(d);
    case "$hour": return pad(h);
    case "$minute": return pad(mi);
    case "$hhour": return pad(Math.floor(mi / 30));
    case "$qhour": return pad(Math.floor(mi / 15));
    case "$now": return `${y}-${pad(mo)}-${pad(d)}`;
    case "$wday": return String(utc ? now.getUTCDay() : now.getDay());
    default: return undefined;
  }
}

/** timereported and timegenerated with a date-... option (the reception time here). */
function dateOption(options: string[], now: Date): string | undefined {
  for (const o of options) {
    switch (o) {
      case "date-year": return String(now.getFullYear());
      case "date-month": return pad(now.getMonth() + 1);
      case "date-day": return pad(now.getDate());
      case "date-hour": return pad(now.getHours());
      case "date-minute": return pad(now.getMinutes());
      case "date-second": return pad(now.getSeconds());
      case "date-mysql": return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
      case "date-rfc3339": case "date-iso": return now.toISOString();
      case "date-unixtimestamp": return String(Math.floor(now.getTime() / 1000));
    }
  }
  return undefined;
}

const NOMATCH: Record<string, (whole: string) => string> = {
  DFLT: () => "**NO MATCH**", BLANK: () => "", ZERO: () => "0", FIELD: (whole) => whole,
};

/** A path (or any template text) filled in for a message: each property's value, the time
 * properties at ``now``. What it cannot fill in shows as %name% and is listed in ``missing``. */
export function renderTemplate(parts: TemplatePart[], props: Record<string, string>, now: Date): { text: string; missing: string[] } {
  let text = "";
  const missing: string[] = [];
  for (const p of parts) {
    if (typeof p.text === "string") { text += p.text; continue; }
    const name = (p.property ?? "").toLowerCase();
    const options = (p.options ?? "").split(",").map((o) => o.trim()).filter(Boolean);
    let v: string | undefined = timeProperty(name, now);
    if (v === undefined && (name === "timereported" || name === "timegenerated" || name === "timestamp")) v = dateOption(options, now);
    if (v === undefined) {
      const prop = ALIASES[name] ?? name;
      v = props[prop];
    }
    if (v === undefined) {
      missing.push(`%${p.property}% (the tester does not fill it in)`);
      text += `%${p.property ?? ""}%`;
      continue;
    }
    if (p.regex) {
      const rx = p.regex;
      if (typeof rx.pattern !== "string") {
        missing.push(`the regex on %${p.property}% (${rx.tooComplex ? "too complex to run here" : "left out of this catalog"})`);
        text += `%${p.property}:R%`;
        continue;
      }
      const re = compiled(rx.pattern, "g");
      if (!re) {
        missing.push(`the regex on %${p.property}% (it could not be run here)`);
        text += `%${p.property}:R%`;
        continue;
      }
      const want = rx.match ?? 0;
      let m: RegExpExecArray | null = null;
      for (let i = 0; i <= want; i++) {
        m = re.exec(v);
        if (!m) break;
        if (m[0] === "") re.lastIndex++;
      }
      const sub = m ? m[rx.submatch ?? 0] : undefined;
      v = sub ?? (NOMATCH[rx.nomatch ?? "DFLT"] ?? NOMATCH.DFLT)(v);
    } else if (p.from !== undefined && p.to !== undefined && /^\d+$/.test(p.from) && /^\d+$/.test(p.to)) {
      v = v.slice(Math.max(0, Number(p.from) - 1), Number(p.to));
    }
    if (options.includes("lowercase")) v = v.toLowerCase();
    if (options.includes("uppercase")) v = v.toUpperCase();
    if (p.secpath === "replace" || options.includes("secpath-replace")) v = v === "." || v === ".." ? "_" : v.replace(/\//g, "_");
    else if (p.secpath === "drop" || options.includes("secpath-drop")) v = v === "." || v === ".." ? "" : v.replace(/\//g, "");
    text += v;
  }
  return { text, missing };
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
  /** Commented-out rules, never run. */
  disabled: number;
}

const MAX_CALL_DEPTH = 8;
/** Rules looked at for one message at most (calls can repeat a ruleset). */
const MAX_STEPS = 20_000;

/** The rulesets messages can arrive at: those listeners name, then those with rules, the
 * default one when nothing names any. */
export function rulesetsOf(config: RsyslogConfig): string[] {
  const out: string[] = [];
  const add = (n?: string) => { if (n && !out.includes(n)) out.push(n); };
  for (const l of config.listeners) add(l.ruleset);
  const withRules = [...config.rules].filter((r) => !r.disabled).sort((a, b) => a.order - b.order);
  for (const r of withRules) add(r.ruleset || DEFAULT_RULESET);
  if (!out.length) out.push(DEFAULT_RULESET);
  return out;
}

function template(config: RsyslogConfig, name?: string): RsyslogTemplate | undefined {
  if (!name) return undefined;
  const live = config.templates.filter((t) => !t.disabled);
  return live.find((t) => t.name === name) ?? live.find((t) => t.name.toLowerCase() === name.toLowerCase());
}

function writeOf(a: RsyslogAction, config: RsyslogConfig, props: Record<string, string>, now: Date): Write {
  if (a.type === "dynafile") {
    const t = template(config, a.template);
    if (!t) return { kind: "dynafile", destination: a.destination, template: a.template, path: `?${a.template ?? ""}`, missing: [`the template ${a.template ?? ""} (no file read defines it)`] };
    const r = renderTemplate(t.parts ?? [], props, now);
    return { kind: "dynafile", destination: a.destination, template: a.template, path: r.text, missing: r.missing };
  }
  if (a.type === "file") return { kind: "file", destination: a.destination, path: a.path, missing: [] };
  if (a.type === "forward") {
    const to = a.target ? `${a.target}${a.port ? `:${a.port}` : ""}` : "a server left out of this catalog";
    return { kind: "forward", destination: a.destination, text: `forwards over ${(a.protocol ?? "udp").toUpperCase()} to ${to}`, missing: [] };
  }
  return { kind: "other", text: a.module ? `hands it to ${a.module}` : a.type, missing: [] };
}

/**
 * Run a message through a configuration's rules as rsyslog does: the rules of the ruleset it
 * arrives at, in order; each whose filter matches runs its actions; a stop (or discard) ends
 * it. A call runs the other ruleset's rules there and then (a stop in it ends the message too,
 * unless that ruleset has a queue of its own). Commented-out rules never run. A rule the
 * tester cannot tell about (a value left out, a property it does not fill in, an expression
 * it does not evaluate) is taken as not matching, and listed.
 */
export function evaluate(config: RsyslogConfig, message: TestMessage, options: { ruleset?: string; now?: Date } = {}): Evaluation {
  const props = messageProperties(message, (config.globals.preserveCase ?? "").toLowerCase() !== "off");
  const facility = facilityName(message.facility);
  const severity = severityName(message.severity);
  const now = options.now ?? new Date();
  const byRuleset = new Map<string, RsyslogRule[]>();
  let disabled = 0;
  for (const r of config.rules) {
    if (r.disabled) { disabled++; continue; }
    const name = r.ruleset || DEFAULT_RULESET;
    const l = byRuleset.get(name);
    if (l) l.push(r); else byRuleset.set(name, [r]);
  }
  for (const l of byRuleset.values()) l.sort((a, b) => a.order - b.order);
  const queued = new Set(config.rulesets.filter((r) => r.queue).map((r) => r.name));
  const start = options.ruleset ?? rulesetsOf(config)[0];
  const steps: RuleStep[] = [];

  const run = (name: string, depth: number, calledFrom?: number): RuleStep | undefined => {
    for (const rule of byRuleset.get(name) ?? []) {
      if (steps.length >= MAX_STEPS) return undefined;
      const v = filterMatches(rule.filter, props, facility, severity);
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
          if (stopped && !queued.has(a.ruleset)) return stopped;
          continue;
        }
        step.writes.push(writeOf(a, config, props, now));
      }
      if (step.stops) return step;
    }
    return undefined;
  };
  const stoppedBy = run(start, 0);
  return {
    ruleset: start,
    steps,
    matched: steps.filter((s) => s.result === "match"),
    stoppedBy,
    unknown: steps.filter((s) => s.result === "unknown"),
    disabled,
  };
}

// --- destinations and the inputs that read them ----------------------------------------------

/** A destination's path, folder by folder (after the leading /): each property as %NAME%, and
 * whether the folder is the one named after the sender. */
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

/** A path a destination could write: the sender's folder as "h0st", times and other
 * properties as fixed words (as the build's sample_path, for checking a host_regex). */
export function samplePath(parts: TemplatePart[]): string {
  const now = new Date(2026, 0, 2, 3, 4, 5);
  return parts.map((p) => {
    if (typeof p.text === "string") return p.text;
    if (p.host) return "h0st";
    const name = (p.property ?? "").toLowerCase();
    return timeProperty(name, now) ?? (["hostname", "fromhost", "fromhost-ip", "source"].includes(name) ? "h0st" : "x");
  }).join("");
}

export type HostVerdict = "right" | "wrong" | "unset" | "fromEvent" | "unknown";

/** Whether a Splunk input that reads a destination's files gives the events the sender's name
 * as host (as the build's rsyslogHostSegment check): its host_segment is the sender's folder,
 * or its host_regex captures it; fine either way when its sourcetype takes the host from the
 * event (``fromEvent``: syslog, or an index-time rule that sets the host). */
export function hostVerdict(input: Entity, dest: RsyslogDestination, fromEvent: ReadonlySet<string>): { verdict: HostVerdict; setting: string } {
  const p = (input.properties ?? {}) as Record<string, unknown>;
  const seg = p.hostSegment;
  const rx = p.hostRegex;
  const setting = seg !== undefined && seg !== null && seg !== "" ? `host_segment = ${String(seg)}`
    : typeof rx === "string" && rx ? `host_regex = ${rx}` : "neither";
  if (typeof p.sourcetype === "string" && fromEvent.has(p.sourcetype)) return { verdict: "fromEvent", setting };
  const want = dest.hostSegment;
  if (!want) return { verdict: "unknown", setting };
  if (seg !== undefined && seg !== null && seg !== "") return { verdict: Number(String(seg).trim()) === want ? "right" : "wrong", setting };
  if (typeof rx === "string" && rx) {
    try {
      const m = new RegExp(rx).exec(samplePath(dest.pathParts));
      return { verdict: m && m[1] === "h0st" ? "right" : "wrong", setting };
    } catch {
      return { verdict: "unknown", setting };
    }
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
