/**
 * Reading Splunk's cron schedules (cron_schedule): which minutes of the hour a search starts
 * in, and about how often it runs. Splunk uses standard five-field cron: minute, hour, day of
 * the month, month, day of the week.
 */

const DOW_NAMES: Record<string, number> = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };
const MONTH_NAMES: Record<string, number> = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };

/**
 * The values one cron field allows, in order, without repeats; undefined when it cannot be
 * read. Understands `*`, `*\/n`, single values, ranges `a-b`, steps `a-b/n` and `a/n` (from a
 * to the end), and comma lists of any of these. Names (MON, JAN) are read where `names` gives
 * them.
 */
export function parseCronField(field: string, min: number, max: number, names?: Record<string, number>): number[] | undefined {
  const text = field.trim().toLowerCase();
  if (!text) return undefined;
  const value = (s: string): number | undefined => {
    if (names && s in names) return names[s];
    if (!/^\d+$/.test(s)) return undefined;
    return Number(s);
  };
  const out = new Set<number>();
  for (const part of text.split(",")) {
    const m = /^([^/]+)(?:\/(\d+))?$/.exec(part);
    if (!m) return undefined;
    const step = m[2] === undefined ? 1 : Number(m[2]);
    if (!(step >= 1)) return undefined;
    let lo: number | undefined, hi: number | undefined;
    if (m[1] === "*" || m[1] === "?") {
      lo = min;
      hi = max;
    } else if (m[1].includes("-")) {
      const [a, b, ...rest] = m[1].split("-");
      if (rest.length) return undefined;
      lo = value(a);
      hi = value(b);
    } else {
      lo = value(m[1]);
      // "5/15": from 5 to the end, every 15; a bare "5" is that value alone.
      hi = m[2] === undefined ? lo : max;
    }
    if (lo === undefined || hi === undefined || lo < min || hi > max || lo > hi) return undefined;
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return [...out].sort((a, b) => a - b);
}

/** The five fields of a cron expression, or undefined when it does not have five. */
function fields(cron: string): string[] | undefined {
  const f = cron.trim().split(/\s+/);
  return f.length === 5 && f[0] !== "" ? f : undefined;
}

/** The minutes of the hour (0-59) a cron schedule starts in; undefined when unreadable. */
export function cronMinutes(cron: string): number[] | undefined {
  const f = fields(cron);
  return f ? parseCronField(f[0], 0, 59) : undefined;
}

/**
 * About how many times a day a cron schedule runs, on average over a week (a weekly search
 * runs 1/7 a day, one on the first of the month about 1/30). Undefined when unreadable.
 */
export function runsPerDay(cron: string): number | undefined {
  const f = fields(cron);
  if (!f) return undefined;
  const minutes = parseCronField(f[0], 0, 59);
  const hours = parseCronField(f[1], 0, 23);
  const dom = parseCronField(f[2], 1, 31);
  const months = parseCronField(f[3], 1, 12, MONTH_NAMES);
  // 7 is Sunday as well as 0.
  const dowRaw = parseCronField(f[4], 0, 7, DOW_NAMES);
  if (!minutes || !hours || !dom || !months || !dowRaw) return undefined;
  const dow = new Set(dowRaw.map((d) => d % 7));
  const domAll = f[2] === "*" || f[2] === "?";
  const dowAll = f[4] === "*" || f[4] === "?";
  // Cron runs on a day that matches either field when both are limited.
  let days: number;
  if (domAll && dowAll) days = 1;
  else if (domAll) days = dow.size / 7;
  else if (dowAll) days = Math.min(1, dom.length / 30.44);
  else days = Math.min(1, dom.length / 30.44 + dow.size / 7);
  return minutes.length * hours.length * days * (months.length / 12);
}

/** A plain-English group for how often a search runs. */
export function frequencyLabel(perDay: number | undefined): string {
  if (perDay === undefined) return "Schedule not understood";
  if (perDay >= 288) return "Every 5 minutes or more often";
  if (perDay >= 96) return "Every 6 to 15 minutes";
  if (perDay >= 24) return "Every 16 to 60 minutes";
  if (perDay >= 1) return "Every few hours to daily";
  return "Less than daily";
}

/** The frequency groups in order, most often first. */
export const FREQUENCY_ORDER = [
  "Every 5 minutes or more often",
  "Every 6 to 15 minutes",
  "Every 16 to 60 minutes",
  "Every few hours to daily",
  "Less than daily",
  "Schedule not understood",
];
