/**
 * The exchange at a glance, for the Home page: imported stacks whose copy is old, and on a
 * master, a scheduled import that keeps failing or has stopped running. Both are otherwise
 * seen only on the Build page, which few people open between problems.
 */
import type { Instance } from "../generated/catalog";
import { overdue, intervalWords, type ImportCheck } from "./importSchedule";
import type { Schedule } from "./schedule";
import { staleBadge } from "./transfer";

export interface ExchangeLine {
  id: "failing" | "overdue" | "stale";
  tone: "warning" | "critical";
  text: string;
  /** Where to act on it, and the link's words. */
  to: string;
  link: string;
}

/** Failures in a row from which a failing import is critical: one can be a blip (a search
 * head restart, the index briefly not searchable); three in a row is not. */
export const FAILING_CRITICAL = 3;
const NAMES_SHOWN = 3;
export const IMPORT_SCHEDULE_LINK = "/build?section=build-import-schedule";
export const IMPORTED_STACKS_LINK = "/build?tab=imports&section=build-transfer";

const when = (iso?: string) => {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(t) ? "" : new Date(t).toLocaleString();
};

/** The lines to show (none: nothing to say). ``schedule``/``check``: the scheduled import's
 * report and its last check, read only on a master (null or undefined elsewhere, or when
 * they could not be read: then only the stacks' ages are judged). */
export function exchangeStatus(input: {
  instances: Instance[];
  schedule?: Pick<Schedule, "enabled" | "cron" | "updated"> | null;
  check?: ImportCheck | null;
  /** The index the scheduled import checks, for the stale stacks' wording. */
  index?: string;
  staleDays: number;
  now?: number;
}): ExchangeLine[] {
  const { instances, schedule, check, staleDays } = input;
  const now = input.now ?? Date.now();
  const out: ExchangeLine[] = [];
  // Only while it runs on a schedule: a failed Check now with the schedule off is the
  // panel's business, and nothing would come to clear it here.
  if (schedule?.enabled && check?.state === "failed") {
    const n = Math.max(1, check.failuresInRow ?? 1);
    const since = n > 1 && check.failingSince ? ` since ${when(check.failingSince)}` : "";
    const why = check.message.length > 200 ? `${check.message.slice(0, 199)}…` : check.message;
    out.push({
      id: "failing",
      tone: n >= FAILING_CRITICAL ? "critical" : "warning",
      text: `The scheduled import ${n === 1 ? "failed its last check" : `has failed ${n} checks in a row${since}`}${why ? `: ${why}` : ""}`,
      to: IMPORT_SCHEDULE_LINK,
      link: "Scheduled import",
    });
  }
  const late = schedule?.enabled ? overdue(schedule.cron, check?.finishedAt ?? check?.startedAt, now, schedule.updated) : null;
  if (late) {
    out.push({
      id: "overdue",
      tone: "warning",
      text: `The scheduled import has not run since ${when(late.since)} (expected every ${intervalWords(late.every)}): Splunk's scheduler may be skipping it, or it was turned off outside this app`,
      to: IMPORT_SCHEDULE_LINK,
      link: "Scheduled import",
    });
  }
  const stale = instances.filter((i) => i.imported && staleBadge(i.imported, staleDays, undefined, now));
  if (stale.length) {
    const names = stale.slice(0, NAMES_SHOWN).map((i) => i.name || i.id);
    const more = stale.length > NAMES_SHOWN ? ` and ${stale.length - NAMES_SHOWN} more` : "";
    const fromIndex = !!input.index && stale.every((i) => i.imported?.index === input.index);
    out.push({
      id: "stale",
      tone: "warning",
      text: `${stale.length === 1 ? "1 imported stack has" : `${stale.length} imported stacks have`} not been refreshed for over ${staleDays} day${staleDays === 1 ? "" : "s"} (${names.join(", ")}${more})${fromIndex ? `: no newer copy came to index ${input.index}` : ""}`,
      to: IMPORTED_STACKS_LINK,
      link: "Imported stacks",
    });
  }
  // Shown as sentences: a check's own message may end with a full stop already.
  return out.map((l) => ({ ...l, text: l.text.replace(/[.\s]+$/, "") }));
}
