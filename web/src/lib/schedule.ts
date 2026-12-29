import { APP, splunkdUrl } from "./splunkSource";
import { formKey, redactOption, withNeeds, type BuildOptions } from "./splunkBuild";
import type { ImportOptions } from "./importSchedule";
import type { SendOptions } from "./sending";

/** The scheduled report the app ships (disabled) for building on a schedule. */
export const SCHEDULE_NAME = "Licoryx Delvecat - scheduled build";
/** The one it ships (disabled) for importing what other stacks send to an index, between builds. */
export const IMPORT_SCHEDULE_NAME = "Licoryx Delvecat - scheduled import";
/** Only the app's own two reports are ever read or written here. */
type ReportName = typeof SCHEDULE_NAME | typeof IMPORT_SCHEDULE_NAME;
const path = (name: ReportName) => `/servicesNS/nobody/${APP}/saved/searches/${encodeURIComponent(name)}`;

export type Frequency = "daily" | "weekly" | "custom";
export interface Schedule {
  enabled: boolean;
  cron: string;
  search: string;
  nextRun?: string;
  /** When the report was last saved (Splunk's ``updated``): a schedule turned on just now is
   * not late yet, however long ago the last run was. */
  updated?: string;
  /** Whether the viewer may change it (through the app's schedule endpoint). */
  canWrite: boolean;
}
export interface When {
  frequency: Frequency;
  hour: number;
  minute: number;
  day: number; // 0 Sunday .. 6 Saturday
  cron: string; // as given, for custom
}

export const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/** The cron expression of a daily or weekly time (Splunk's clock), or a custom one as given. */
export function toCron(w: When): string {
  if (w.frequency === "custom") return w.cron.trim();
  const m = Math.min(59, Math.max(0, Math.round(w.minute)));
  const h = Math.min(23, Math.max(0, Math.round(w.hour)));
  return w.frequency === "weekly" ? `${m} ${h} * * ${w.day}` : `${m} ${h} * * *`;
}

/** Read a cron expression back as daily or weekly where it is one; custom otherwise. */
export function fromCron(cron: string): When {
  const base: When = { frequency: "custom", hour: 2, minute: 17, day: 1, cron };
  const m = /^(\d{1,2}) (\d{1,2}) \* \* (\*|[0-6])$/.exec(cron.trim());
  if (!m) return base;
  const [minute, hour] = [Number(m[1]), Number(m[2])];
  if (minute > 59 || hour > 23) return base;
  return m[3] === "*" ? { ...base, frequency: "daily", hour, minute } : { ...base, frequency: "weekly", hour, minute, day: Number(m[3]) };
}

export function describe(cron: string): string {
  const w = fromCron(cron);
  const t = `${String(w.hour).padStart(2, "0")}:${String(w.minute).padStart(2, "0")}`;
  return w.frequency === "daily" ? `every day at ${t}` : w.frequency === "weekly" ? `every ${DAYS[w.day]} at ${t}` : `on the schedule ${cron}`;
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Splunk's next run time as a time Date reads (ISO): "2026-11-29 02:17:00 CET" is in the
 * server's zone, named by an abbreviation browsers do not know (CET, IST, AEDT) and that can
 * mean several zones (IST: India, Ireland, Israel). UTC, GMT and numeric offsets give the
 * exact time; with a zone name the time is read on Splunk's clock, as the schedule itself
 * is. A number is epoch seconds. Undefined when it is not a time.
 */
export function splunkTime(v: unknown): string | undefined {
  if (typeof v === "number") return Number.isFinite(v) && v > 0 ? new Date(v * 1000).toISOString() : undefined;
  if (typeof v !== "string") return undefined;
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)(?:\.\d+)?\s*(Z|UTC|GMT|UT|[+-]\d{2}:?\d{2}|[A-Za-z][A-Za-z0-9+-]*)?$/.exec(v.trim());
  if (!m) return undefined;
  const [, date, clock, zone] = m;
  const time = clock.length === 5 ? `${clock}:00` : clock;
  const offset = !zone ? "" : /^(Z|UTC|GMT|UT)$/i.test(zone) ? "Z" : /^[+-]\d/.test(zone) ? zone.replace(/^([+-]\d{2}):?(\d{2})$/, "$1:$2") : "";
  const iso = `${date}T${time}${offset}`;
  return Number.isNaN(new Date(iso).getTime()) ? undefined : iso;
}

export async function readSchedule(fetchFn: Fetch = (u, i) => fetch(u, i), name: ReportName = SCHEDULE_NAME): Promise<Schedule | null> {
  const resp = await fetchFn(splunkdUrl(`${path(name)}?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Could not read the schedule (HTTP ${resp.status})`);
  type Body = { entry: { content: Record<string, unknown>; updated?: unknown; acl?: { can_write?: boolean } }[] };
  const e = ((await resp.json()) as Body).entry[0];
  const c = e.content;
  const on = (v: unknown) => v === true || v === 1 || v === "1" || v === "true";
  return {
    enabled: !on(c.disabled) && on(c.is_scheduled),
    cron: String(c.cron_schedule ?? ""),
    search: String(c.search ?? ""),
    nextRun: splunkTime(c.next_scheduled_time),
    ...(typeof e.updated === "string" && !Number.isNaN(Date.parse(e.updated)) ? { updated: e.updated } : {}),
    // Only publishers and admins can read the report (default.meta), and the app's schedule
    // endpoint writes it for both: Splunk's own can_write is false for publishers, since they
    // may not write its search text themselves.
    canWrite: true,
  };
}

/** The build options the scheduled build is saved with, as the app's schedule endpoint takes
 * them: the endpoint writes the search itself (it runs as Splunk's system user), the same
 * one buildSearch makes. The parts go with what they need, as a build here runs them. */
export interface BuildScheduleOptions {
  parts: string[];
  searchTimeout: number;
  redact: "none" | "internal";
  fieldIndexes?: string;
  rsyslogPaths?: string;
  acsStack?: string;
  instance?: string;
  instanceName?: string;
  role?: "master" | "slave";
  hostName?: string;
  webUrl?: string;
  replaceSmaller?: boolean;
  importIndex?: string;
  importNew?: boolean;
  importHosts?: string;
  maxParts?: number;
  maxSizeMb?: number;
}

export function buildScheduleOptions(o: BuildOptions): BuildScheduleOptions {
  const out: BuildScheduleOptions = {
    parts: withNeeds(o.parts),
    searchTimeout: Math.max(0, Math.round(o.searchTimeout)),
    redact: redactOption(o.redact),
  };
  const text = (v: string | undefined) => (v ?? "").trim();
  if (o.parts.includes("fields") && text(o.fieldIndexes)) out.fieldIndexes = text(o.fieldIndexes);
  if (o.parts.includes("rsyslog") && text(o.rsyslogPaths)) out.rsyslogPaths = text(o.rsyslogPaths);
  if (o.parts.includes("acsAllowlists") && text(o.acsStack)) out.acsStack = text(o.acsStack).toLowerCase();
  if (text(o.instance)) out.instance = text(o.instance);
  if (text(o.instanceName)) out.instanceName = text(o.instanceName);
  if (o.delvecatRole === "master" || o.delvecatRole === "slave") out.role = o.delvecatRole;
  if (text(o.hostName)) out.hostName = text(o.hostName);
  if (o.webUrl) out.webUrl = o.webUrl;
  if (o.replaceSmaller) out.replaceSmaller = true;
  if (text(o.importIndex)) {
    out.importIndex = text(o.importIndex);
    if (o.importNew !== undefined) out.importNew = o.importNew;
    if (text(o.importHosts)) out.importHosts = text(o.importHosts);
    if (o.maxParts !== undefined) out.maxParts = o.maxParts;
    if (o.maxSizeMb !== undefined) out.maxSizeMb = o.maxSizeMb;
  }
  return out;
}

/** What the Build page asks the app's schedule endpoint for: one of its own two reports on
 * (when, and with which options) or off (its search and time stay as saved). */
export type ScheduleRequest =
  | { report: "build"; enabled: true; cron: string; options: BuildScheduleOptions; sendIndex?: string; send?: SendOptions }
  | { report: "import"; enabled: true; cron: string; options: ImportOptions }
  | { report: "build" | "import"; enabled: false };

/**
 * Turn a schedule on or off, through the app's endpoint /services/delvecat/schedule. The
 * reports run as Splunk's system user, so the page never writes their search: it sends the
 * options and the endpoint (publishers and admins only) writes the search from them.
 */
export async function saveSchedule(req: ScheduleRequest, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<void> {
  const problem = req.enabled ? optionsProblem(req.options) : null;
  if (problem) throw new Error(problem);
  const headers: Record<string, string> = { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" };
  const key = formKey();
  if (key) headers["X-Splunk-Form-Key"] = key;
  const resp = await fetchFn(splunkdUrl("/services/delvecat/schedule?output_mode=json"), { method: "POST", credentials: "same-origin", headers, body: JSON.stringify(req) });
  if (resp.ok) return;
  const msg = await resp.json().then((b: { error?: unknown }) => (typeof b?.error === "string" ? b.error : "")).catch(() => "");
  if (resp.status === 404) throw new Error("The schedule endpoint is not available: update the app on this Splunk, then restart Splunk.");
  if ((resp.status === 401 || resp.status === 403) && !msg) throw new Error(`Only catalog publishers (delvecat_publisher) and admins can schedule ${req.report === "build" ? "builds" : "imports"}.`);
  throw new Error(msg || `Could not save the schedule (HTTP ${resp.status})`);
}

/** Why the endpoint would refuse these options for their text, said before asking it: a $,
 * a backtick or a control character in any text value (the endpoint refuses them because
 * Splunk fills $name$ tokens in when a report is started, and a backtick starts a macro). */
/** A $, a backtick or a control character (code point below 32, or 127). */
const unsafeText = (v: string) => [...v].some((c) => c === "$" || c === "`" || c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127);

export function optionsProblem(options: object): string | null {
  for (const [name, v] of Object.entries(options)) {
    if (typeof v === "string" && unsafeText(v)) return `${name} may not hold $, backticks or control characters.`;
  }
  return null;
}

/** Whether a saved search is one this page has the app write: | delvecatbuild (sent on to an
 * index or not) or | delvecatimport, with nothing piped after. Another one was written
 * past the page (by an admin, or before publishers lost write access to the report). */
export function isAppSearch(search: string, name: ReportName = SCHEDULE_NAME): boolean {
  const s = search.trim();
  if (/[`$\n\r]/.test(s)) return false;
  return (name === SCHEDULE_NAME ? BUILD_SEARCH : IMPORT_SEARCH).test(s);
}
// One option: name=value, the value bare or in double quotes (escapes allowed).
const ARG = String.raw`[a-z]+=(?:"(?:[^"\\]|\\.)*"|[^\s"|\[\]]+)`;
const BUILD_SEARCH = new RegExp(String.raw`^\| delvecatbuild(?: ${ARG})*(?: \| collect index=[A-Za-z0-9_][A-Za-z0-9_-]{0,79})?$`);
const IMPORT_SEARCH = new RegExp(String.raw`^\| delvecatimport(?: ${ARG})+$`);
