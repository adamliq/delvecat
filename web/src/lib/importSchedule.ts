/**
 * The scheduled import, for a master Delvecat that other stacks send their catalogs to: the
 * app's own report "Licoryx Delvecat - scheduled import" runs `| delvecatimport`, which looks
 * in the exchange index for newer copies of the stacks imported from it (and new stacks when
 * asked) and imports them without a build. Its last check is kept in the app's collection
 * (document "indexImport").
 */
import { APP, COLLECTION, splunkdUrl } from "./splunkSource";
import { invalidHosts, isImportIndex, parseHostList, splQuote } from "./splunkBuild";
import { DEFAULT_EXCHANGE_INDEX } from "./transfer";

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

export interface ImportOptions {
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
  return "";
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
  return `| delvecatimport ${args.join(" ")}`;
}

/** The options a saved search of | delvecatimport was saved with. */
export function importOptions(search: string | undefined): ImportOptions {
  const s = search ?? "";
  const index = /\bindex=("?)([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\1(?=\s|\||$)/.exec(s)?.[2] ?? DEFAULT_EXCHANGE_INDEX;
  const m = /\bimporthosts=(?:"([^"]*)"|([^\s|"]+))/.exec(s);
  const hosts = parseHostList(m?.[1] ?? m?.[2] ?? "");
  const importNew = /\bimportnew=("?)(true|t|1|yes|y)\1(?=\s|\||$)/i.test(s) || hosts.length > 0;
  return { index, importNew, importHosts: hosts.join(", ") };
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
  reports?: { status: string; message: string }[];
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** The last check (null: none yet). */
export async function readImportCheck(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<ImportCheck | null> {
  const path = `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}/indexImport?output_mode=json`;
  const resp = await fetchFn(splunkdUrl(path), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Could not read the last import check (HTTP ${resp.status})`);
  const doc = (await resp.json()) as Record<string, unknown> | null;
  const states = ["imported", "nothing", "skipped", "failed"];
  // The collection is shared (publishers can write it): only what the panel shows, field by
  // field and as text, so that nothing else written there can reach the page.
  if (!doc || typeof doc !== "object" || !states.includes(String(doc.state))) return null;
  const text = (v: unknown) => (typeof v === "string" ? v : undefined);
  const names = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : undefined);
  const generation = typeof doc.generation === "number" ? String(doc.generation) : text(doc.generation);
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
  };
}

/** The last check in a few words, for the panel's heading line. */
export function checkSummary(c: ImportCheck): string {
  if (c.state === "imported") return "Imported";
  if (c.state === "nothing") return "Nothing new";
  if (c.state === "skipped") return "Skipped";
  return "Failed";
}
