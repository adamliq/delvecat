import { APP, splunkdUrl } from "./splunkSource";
import { formKey } from "./splunkBuild";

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
  /** Whether the viewer may change it. */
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
  type Body = { entry: { content: Record<string, unknown>; acl?: { can_write?: boolean } }[] };
  const e = ((await resp.json()) as Body).entry[0];
  const c = e.content;
  const on = (v: unknown) => v === true || v === 1 || v === "1" || v === "true";
  return {
    enabled: !on(c.disabled) && on(c.is_scheduled),
    cron: String(c.cron_schedule ?? ""),
    search: String(c.search ?? ""),
    nextRun: splunkTime(c.next_scheduled_time),
    canWrite: e.acl?.can_write !== false,
  };
}

/** Turn the schedule on (with this search and cron) or off. Only the app's own report. */
export async function saveSchedule(s: { enabled: boolean; cron: string; search: string }, fetchFn: Fetch = (u, i) => fetch(u, i), name: ReportName = SCHEDULE_NAME): Promise<void> {
  const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded", "X-Requested-With": "XMLHttpRequest" };
  const key = formKey();
  if (key) headers["X-Splunk-Form-Key"] = key;
  const body = new URLSearchParams({
    output_mode: "json",
    search: s.search,
    cron_schedule: s.cron,
    is_scheduled: "1",
    disabled: s.enabled ? "0" : "1",
  });
  const resp = await fetchFn(splunkdUrl(path(name)), { method: "POST", credentials: "same-origin", headers, body: body.toString() });
  if (resp.status === 401 || resp.status === 403) throw new Error(`Only catalog publishers (delvecat_publisher) and admins can schedule ${name === SCHEDULE_NAME ? "builds" : "imports"}.`);
  if (!resp.ok) {
    const msg = await resp.json().then((b: { messages?: { text: string }[] }) => b.messages?.map((m) => m.text).join("; ")).catch(() => "");
    throw new Error(msg || `Could not save the schedule (HTTP ${resp.status})`);
  }
}
