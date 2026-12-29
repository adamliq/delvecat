/**
 * The scheduled import, for a master Delvecat that other stacks send their catalogs to: the
 * app's own report "Licoryx Delvecat - scheduled import" runs `| delvecatimport`, which looks
 * in the exchange index for newer copies of the stacks imported from it (and new stacks when
 * asked) and imports them without a build. Its last check is kept in the app's collection
 * (document "indexImport").
 */
import { APP, COLLECTION, splunkdUrl } from "./splunkSource";
import { invalidHosts, isImportIndex, limitArgs, limitsOf, limitsProblem, parseHostList, splQuote, type CopyLimits } from "./splunkBuild";
import { DEFAULT_EXCHANGE_INDEX, staleImportDays } from "./transfer";

export type ImportFrequency = "15m" | "hourly" | "4h" | "daily" | "custom";
export interface ImportWhen {
  frequency: ImportFrequency;
  hour: number;
  minute: number;
  cron: string; // as given, for custom
}

// Off the quarter hours the scheduled build is likely set to (02:17 by default) and off
// :00, when most of Splunk's own schedules run.
const EVERY_15 = "7,22,37,52 * * * *";
const HOURLY = "37 * * * *";
const EVERY_4H = "37 */4 * * *";
export const DEFAULT_IMPORT_CRON = EVERY_15;

export const FREQUENCIES: { id: ImportFrequency; label: string }[] = [
  { id: "15m", label: "Every 15 minutes" },
  { id: "hourly", label: "Every hour" },
  { id: "4h", label: "Every 4 hours" },
  { id: "daily", label: "Every day" },
  { id: "custom", label: "Custom (cron)" },
];

export function importCron(w: ImportWhen): string {
  if (w.frequency === "15m") return EVERY_15;
  if (w.frequency === "hourly") return HOURLY;
  if (w.frequency === "4h") return EVERY_4H;
  if (w.frequency === "custom") return w.cron.trim();
  const m = Math.min(59, Math.max(0, Math.round(w.minute)));
  const h = Math.min(23, Math.max(0, Math.round(w.hour)));
  return `${m} ${h} * * *`;
}

/** A cron expression read back as one of the choices where it is one; custom otherwise. */
export function importWhen(cron: string): ImportWhen {
  const c = cron.trim().replace(/\s+/g, " ");
  const base: ImportWhen = { frequency: "custom", hour: 5, minute: 47, cron: c };
  if (c === EVERY_15) return { ...base, frequency: "15m" };
  if (c === HOURLY) return { ...base, frequency: "hourly" };
  if (c === EVERY_4H) return { ...base, frequency: "4h" };
  const m = /^(\d{1,2}) (\d{1,2}) \* \* \*$/.exec(c);
  if (m && Number(m[1]) <= 59 && Number(m[2]) <= 23) return { ...base, frequency: "daily", minute: Number(m[1]), hour: Number(m[2]) };
  return base;
}

export function describeImport(cron: string): string {
  const w = importWhen(cron);
  if (w.frequency === "15m") return "every 15 minutes";
  if (w.frequency === "hourly") return "every hour";
  if (w.frequency === "4h") return "every 4 hours";
  if (w.frequency === "daily") return `every day at ${String(w.hour).padStart(2, "0")}:${String(w.minute).padStart(2, "0")}`;
  return `on the schedule ${cron}`;
}

export interface ImportOptions extends CopyLimits {
  index: string;
  /** Also import the stacks not in the catalog yet sent there. */
  importNew: boolean;
  /** With importNew: only from these hosts (comma-separated); empty for any. */
  importHosts: string;
}

export const DEFAULT_IMPORT_OPTIONS: ImportOptions = { index: DEFAULT_EXCHANGE_INDEX, importNew: false, importHosts: "" };

/** Why these options cannot be saved or run, or "" when they can. */
export function importOptionsProblem(o: ImportOptions): string {
  if (!isImportIndex(o.index.trim())) return "Not an index name (letters, digits, _ and -, up to 80 characters).";
  const bad = o.importNew ? invalidHosts(o.importHosts) : [];
  if (bad.length) return `Not host names: ${bad.join(", ")} (letters, digits, dots, - and _).`;
  return limitsProblem(o);
}

/** The SPL of the scheduled import (only valid options are written). */
export function importSearch(o: ImportOptions): string {
  const index = o.index.trim();
  const args = [`index=${isImportIndex(index) ? index : DEFAULT_EXCHANGE_INDEX}`];
  if (o.importNew) {
    args.push("importnew=true");
    const hosts = parseHostList(o.importHosts);
    if (hosts.length && !invalidHosts(o.importHosts).length) args.push(`importhosts=${splQuote(hosts.join(","))}`);
  }
  args.push(...limitArgs(o));
  return `| delvecatimport ${args.join(" ")}`;
}

/** The options a saved search of | delvecatimport was saved with. */
export function importOptions(search: string | undefined): ImportOptions {
  const s = search ?? "";
  const index = /\bindex=("?)([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\1(?=\s|\||$)/.exec(s)?.[2] ?? DEFAULT_EXCHANGE_INDEX;
  const m = /\bimporthosts=(?:"([^"]*)"|([^\s|"]+))/.exec(s);
  const hosts = parseHostList(m?.[1] ?? m?.[2] ?? "");
  const importNew = /\bimportnew=("?)(true|t|1|yes|y)\1(?=\s|\||$)/i.test(s) || hosts.length > 0;
  return { index, importNew, importHosts: hosts.join(", "), ...limitsOf(s) };
}

/** Whether the scheduled import is still as the app ships it (off, with the shipped search):
 * nobody chose its index yet, so the panel may start from the one used elsewhere. */
export function neverSaved(s: { enabled: boolean; search?: string }): boolean {
  return !s.enabled && (s.search ?? "").trim().replace(/\s+/g, " ") === importSearch(DEFAULT_IMPORT_OPTIONS);
}

/** The values a cron field can take (minute 0-59, hour 0-23), or null when it is not one
 * of the simple forms (*, a number, a list, a range, a step). */
function cronValues(field: string, max: number): Set<number> | null {
  const out = new Set<number>();
  for (const part of field.split(",")) {
    const m = /^(\*|(\d+)(?:-(\d+))?)(?:\/(\d+))?$/.exec(part);
    if (!m) return null;
    const from = m[1] === "*" ? 0 : Number(m[2]);
    const to = m[1] === "*" ? max : m[3] !== undefined ? Number(m[3]) : m[4] ? max : from;
    const step = m[4] ? Number(m[4]) : 1;
    if (step < 1 || from > to || to > max) return null;
    for (let v = from; v <= to; v += step) out.add(v);
  }
  return out;
}

/**
 * The longest wait between two runs of a cron expression, in minutes, when it runs every day
 * (day, month and weekday all *) or on one day of the week: 15 for every 15 minutes, 1440 for
 * once a day, 10080 for once a week. Null when it is not one of the simple forms, or runs on
 * some days of the month: then nothing is called overdue.
 */
export function expectedIntervalMinutes(cron: string): number | null {
  const f = cron.trim().split(/\s+/);
  // Every day, or one day of the week (the scheduled build's weekly choice).
  const weekly = /^[0-7]$/.test(f[4] ?? "");
  if (f.length !== 5 || f[2] !== "*" || f[3] !== "*" || (f[4] !== "*" && !weekly)) return null;
  const minutes = cronValues(f[0], 59);
  const hours = cronValues(f[1], 23);
  if (!minutes?.size || !hours?.size) return null;
  const times = [...hours].flatMap((h) => [...minutes].map((m) => h * 60 + m)).sort((a, b) => a - b);
  let most = times[0] + (weekly ? 7 * 1440 : 1440) - times[times.length - 1];
  for (let i = 1; i < times.length; i++) most = Math.max(most, times[i] - times[i - 1]);
  return most;
}

/** How many expected intervals may pass without a run before a schedule that is on is said to
 * have stopped: a skipped run or two is normal on a busy scheduler. */
export const OVERDUE_INTERVALS = 3;

/** When a schedule that is on should have run again by now and has not: the last run's time,
 * and the interval expected (minutes). Null when it is not late, or that cannot be told. */
export function overdue(cron: string, lastAt: string | undefined, now = Date.now(), savedAt?: string): { since: string; every: number } | null {
  const every = expectedIntervalMinutes(cron);
  const t = lastAt ? Date.parse(lastAt) : NaN;
  if (every === null || Number.isNaN(t)) return null;
  const late = (at: number) => now - at > OVERDUE_INTERVALS * every * 60000;
  // Nor a schedule saved (turned on, or changed) since: it has not had its turn yet.
  const saved = savedAt ? Date.parse(savedAt) : NaN;
  if (!Number.isNaN(saved) && !late(saved)) return null;
  return late(t) ? { since: lastAt!, every } : null;
}

/** "15 minutes", "4 hours", "1 day": an interval in minutes, for "expected every …". */
export function intervalWords(minutes: number): string {
  const unit = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
  if (minutes % 1440 === 0) return unit(minutes / 1440, "day");
  if (minutes % 60 === 0) return unit(minutes / 60, "hour");
  return unit(minutes, "minute");
}

/** Why a cron expression typed by hand is not one Splunk runs, or "" when it is: five
 * fields (minute hour day month weekday), the minute and hour in the forms cron takes. */
export function cronProblem(cron: string): string {
  const fields = cron.trim().split(/\s+/).filter(Boolean);
  const ok =
    fields.length === 5 &&
    cronValues(fields[0], 59) !== null &&
    cronValues(fields[1], 23) !== null &&
    fields.slice(2).every((f) => /^[A-Za-z0-9*,/-]+$/.test(f));
  return ok ? "" : "Not a cron expression: five fields, minute hour day month weekday (for example 37 * * * *).";
}

/**
 * Whether the scheduled import can start in the same minute as the scheduled build: then
 * one of them finds the other holding the catalog (the import skips; a build that finds the
 * import writing waits for it, a few minutes at most). By minute and hour only: days are
 * taken to meet.
 */
export function sameMinute(buildCron: string, importCronText: string): boolean {
  const [bm, bh] = buildCron.trim().split(/\s+/);
  const [im, ih] = importCronText.trim().split(/\s+/);
  if (!bm || !bh || !im || !ih) return false;
  const meet = (a: Set<number> | null, b: Set<number> | null) => !!a && !!b && [...a].some((v) => b.has(v));
  return meet(cronValues(bm, 59), cronValues(im, 59)) && meet(cronValues(bh, 23), cronValues(ih, 23));
}

/** One check, of the last few the document keeps (newest first). */
export interface ImportRun {
  state: ImportCheck["state"];
  startedAt?: string;
  finishedAt?: string;
  added: number;
  refreshed: number;
  /** New stacks it left for a person. */
  decide: number;
  /** The first thing that failed, if anything did. */
  problem?: string;
}

/** What one host last sent of one stack, as the last check saw the index. */
export interface ImportSender {
  stack: string;
  ids: string[];
  host: string;
  /** The newest complete copy this version can take, and when it was sent. */
  generation?: string;
  sentAt?: string;
  /** When the newest copy of any kind was sent (complete or not). */
  newestSentAt?: string;
  /** The copy imported here from this host. */
  heldGeneration?: string;
  heldSentAt?: string;
  /** A newer copy not complete yet, and when a check first saw it. */
  newerIncomplete?: { generation: string; parts: number; received: number; sentAt?: string; firstSeenAt?: string };
  /** Imported from the index, but no copy is there any more. */
  missing?: boolean;
  newerUnreadable?: boolean;
  tooLarge?: boolean;
  /** Seconds between the two newest copies this host sent of this stack: how often it sends. */
  sendGap?: number;
  /** Its newest copy has the same content as the one taken here (built again, nothing
   * changed): not one waiting to be taken. */
  unchanged?: boolean;
  /** When the same content was last noted here as sent again. */
  heldConfirmedAt?: string;
  /** The Licoryx Delvecat version that sent its newest copy. */
  senderVersion?: string;
  /** The stacks a relayed copy came through. */
  via?: string;
}

/** The last check, as | delvecatimport keeps it. */
export interface ImportCheck {
  /** imported: copies taken and the catalog published; nothing: nothing new; skipped: not
   * checked, or not imported (a build or an import held the catalog); failed. */
  state: "imported" | "nothing" | "skipped" | "failed";
  message: string;
  user?: string;
  sid?: string;
  index?: string;
  importNew?: boolean;
  importHosts?: string[] | null;
  startedAt?: string;
  finishedAt?: string;
  added?: string[];
  refreshed?: string[];
  generation?: string;
  /** decide: a new stack left for a person (sent by several hosts, or from a newer version). */
  reports?: { status: string; message: string }[];
  /** Kept from one check to the next: the last time copies were taken. */
  lastImported?: { at: string; added: string[]; refreshed: string[]; generation?: string };
  /** The last check that worked (imported, or found nothing new). */
  lastOkAt?: string;
  failuresInRow?: number;
  failingSince?: string;
  skippedInRow?: number;
  skippingSince?: string;
  runs?: ImportRun[];
  /** New stacks that wait for a person (Imports tab). */
  needsDecision?: string[];
  senders?: ImportSender[];
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** The last check (null: none yet). */
export async function readImportCheck(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<ImportCheck | null> {
  const path = `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}/indexImport?output_mode=json`;
  const resp = await fetchFn(splunkdUrl(path), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Could not read the last import check (HTTP ${resp.status})`);
  const doc = (await resp.json()) as Record<string, unknown> | null;
  // The collection is shared (publishers can write it): only what the panel shows, field by
  // field and as text, so that nothing else written there can reach the page.
  if (!doc || typeof doc !== "object" || !["imported", "nothing", "skipped", "failed"].includes(String(doc.state))) return null;
  const text = (v: unknown) => (typeof v === "string" ? v : undefined);
  const names = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : undefined);
  const generation = typeof doc.generation === "number" ? String(doc.generation) : text(doc.generation);
  // Bounded as the app bounds it (under a million): the collection is shared, and a count
  // is shown (and must never be used to size anything) as it is.
  const count = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 0 && v < 1_000_000 ? v : undefined);
  const record = (v: unknown): Record<string, unknown> | undefined => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined);
  const states = ["imported", "nothing", "skipped", "failed"];
  const last = record(doc.lastImported);
  const runs = Array.isArray(doc.runs)
    ? doc.runs.map(record).filter((r): r is Record<string, unknown> => !!r && states.includes(String(r.state))).slice(0, 20).map((r): ImportRun => ({
        state: r.state as ImportRun["state"], startedAt: text(r.startedAt), finishedAt: text(r.finishedAt),
        added: count(r.added) ?? 0, refreshed: count(r.refreshed) ?? 0, decide: count(r.decide) ?? 0, problem: text(r.problem),
      }))
    : undefined;
  const senders = Array.isArray(doc.senders)
    ? doc.senders.map(record).filter((s): s is Record<string, unknown> => !!s && typeof s.host === "string" && typeof s.stack === "string").slice(0, 200).map((s): ImportSender => {
        const n = record(s.newerIncomplete);
        return {
          stack: s.stack as string, ids: names(s.ids) ?? [], host: s.host as string,
          generation: text(s.generation), sentAt: text(s.sentAt), newestSentAt: text(s.newestSentAt),
          heldGeneration: text(s.heldGeneration), heldSentAt: text(s.heldSentAt),
          newerIncomplete: n && typeof n.generation === "string"
            ? { generation: n.generation, parts: count(n.parts) ?? 0, received: count(n.received) ?? 0, sentAt: text(n.sentAt), firstSeenAt: text(n.firstSeenAt) }
            : undefined,
          missing: s.missing === true || undefined, newerUnreadable: s.newerUnreadable === true || undefined, tooLarge: s.tooLarge === true || undefined,
          sendGap: typeof s.sendGap === "number" && Number.isInteger(s.sendGap) && s.sendGap > 0 && s.sendGap < 100_000_000 ? s.sendGap : undefined,
          unchanged: s.unchanged === true || undefined, heldConfirmedAt: text(s.heldConfirmedAt),
          senderVersion: typeof s.senderVersion === "string" && /^[0-9][0-9A-Za-z.+-]{0,39}$/.test(s.senderVersion) ? s.senderVersion : undefined,
          via: text(s.via)?.slice(0, 200),
        };
      })
    : undefined;
  return {
    state: doc.state as ImportCheck["state"],
    message: typeof doc.message === "string" ? doc.message : "",
    user: text(doc.user),
    sid: text(doc.sid),
    index: text(doc.index),
    importNew: typeof doc.importNew === "boolean" ? doc.importNew : undefined,
    importHosts: names(doc.importHosts) ?? null,
    startedAt: text(doc.startedAt),
    finishedAt: text(doc.finishedAt),
    added: names(doc.added),
    refreshed: names(doc.refreshed),
    generation,
    reports: Array.isArray(doc.reports)
      ? doc.reports
          .filter((r): r is { status?: unknown; message: string } => !!r && typeof r === "object" && typeof (r as { message?: unknown }).message === "string")
          .map((r) => ({ status: String(r.status), message: r.message }))
      : undefined,
    lastImported: last && typeof last.at === "string" ? { at: last.at, added: names(last.added) ?? [], refreshed: names(last.refreshed) ?? [], generation: text(last.generation) } : undefined,
    lastOkAt: text(doc.lastOkAt),
    failuresInRow: count(doc.failuresInRow),
    failingSince: text(doc.failingSince),
    skippedInRow: count(doc.skippedInRow),
    skippingSince: text(doc.skippingSince),
    runs,
    needsDecision: names(doc.needsDecision),
    senders,
  };
}

/** "1 new stack waits for you", "3 new stacks wait for you". */
export function waitingWords(n: number): string {
  return `${n} new stack${n === 1 ? " waits" : "s wait"} for you`;
}

/** The last check in a few words, for the panel's heading line. */
export function checkSummary(c: Pick<ImportCheck, "state" | "needsDecision">): string {
  return runSummary(c.state, c.needsDecision?.length ?? 0);
}

/** What a screen reader is told once Check now has finished (the panel's live region): the
 * result in the words of the Last check box, or that the record read is not of this check
 * (``sid``, the search Check now started), so an older result is not read out as its own. */
export function checkDoneWords(c: Pick<ImportCheck, "state" | "needsDecision" | "message" | "sid"> | null, sid?: string): string {
  if (!c) return "Check done, but its result could not be read.";
  if (sid && c.sid && c.sid !== sid) return "Check done, but the last check recorded is an earlier one: see Splunk's Jobs for this one.";
  const words = c.message.trim();
  return `Check done: ${checkSummary(c)}${words ? `. ${words.charAt(0).toUpperCase()}${words.slice(1)}` : ""}`;
}

/** What the live region says when Check now did not see its search finish: it stopped
 * following it (``stopped``, why), or the search failed. The check may still be running,
 * so "Check done" would be wrong; the reason is what the person needs to hear. */
export function checkStoppedWords(stopped: { why: string; failed: boolean }): string {
  return `${stopped.failed ? "The check failed" : "Check now stopped following the check"}: ${stopped.why}`;
}

/** The same for one of the recent runs, which keeps only how many stacks waited. */
export function runSummary(state: ImportCheck["state"], waiting: number): string {
  if (state === "imported") return "Imported";
  // Not "nothing new" while a new stack waits for someone to choose its host.
  if (state === "nothing" && waiting > 0) return `Nothing taken: ${waitingWords(waiting)}`;
  if (state === "nothing") return "Nothing new";
  if (state === "skipped") return "Skipped";
  return "Failed";
}

/** How long a newer copy may stay incomplete before it is called stuck, not still arriving. */
export const INCOMPLETE_AFTER_MS = 60 * 60 * 1000;

export type SenderState = "current" | "arriving" | "stuck" | "quiet" | "missing" | "notImported" | "waiting" | "unreadable";

/** What the panel says of a sender: its copy taken (current), a newer copy still arriving or
 * stuck incomplete for over an hour, nothing sent for days, no copy in the index any more, a
 * stack not imported here, or a complete newer copy not taken yet. */
export function senderState(s: ImportSender, now = Date.now(), quietDays = staleImportDays()): { state: SenderState; days?: number } {
  const days = (iso?: string) => {
    const t = iso ? Date.parse(iso) : NaN;
    return Number.isNaN(t) ? undefined : Math.floor((now - t) / 86400000);
  };
  if (s.missing) return { state: "missing", days: days(s.heldSentAt) };
  if (s.newerIncomplete) {
    const seen = s.newerIncomplete.firstSeenAt ? Date.parse(s.newerIncomplete.firstSeenAt) : NaN;
    if (!Number.isNaN(seen) && now - seen > INCOMPLETE_AFTER_MS) return { state: "stuck" };
    return { state: "arriving" };
  }
  const quiet = days(s.newestSentAt ?? s.sentAt);
  // As many days as the Imports tab's stale badge (default 7, set per browser there): a
  // slave whose scheduled build is weekly is not "quiet" between two of them.
  if (quiet !== undefined && quiet >= quietDays) return { state: "quiet", days: quiet };
  if (s.newerUnreadable) return { state: "unreadable" };
  if (!s.heldGeneration) return { state: "notImported" };
  if (s.generation && s.generation !== s.heldGeneration && !s.unchanged) return { state: "waiting" };
  return { state: "current" };
}
