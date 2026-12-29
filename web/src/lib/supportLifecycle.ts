/**
 * Splunk's support lifecycle on the Servers page: when each server's release (major.minor)
 * stops being supported. The dates are the table the build used (its health report carries
 * it, a site's own when it replaced the shipped one), else the table shipped with this
 * version (ingestion/src/delvecat_ingest/splunk_support.json, the same file the build reads).
 * Splunk Cloud stacks are left out: Splunk upgrades them.
 */
import shipped from "../../../ingestion/src/delvecat_ingest/splunk_support.json";
import type { Catalog } from "./catalog";
import type { ServerRow } from "./servers";

export type SupportProduct = "enterprise" | "universalForwarder";
export type SupportState = "past" | "soon" | "ok" | "unknown";

export interface SupportTable {
  asOf?: string;
  /** "shipped", or "override" when a site file replaced dates. */
  origin?: string;
  enterprise: Record<string, string>;
  universalForwarder: Record<string, string>;
}

export interface Support {
  product: SupportProduct;
  /** major.minor. */
  release: string;
  /** End of support, YYYY-MM-DD; absent when the table has no date for the release. */
  ends?: string;
  state: SupportState;
  /** Days from the build to the end (negative: past). */
  days?: number;
  /** Set when the release is older than every one the table lists: that oldest release (``ends`` is its date). */
  olderThan?: string;
}

export const DEFAULT_SUPPORT_WARNING_DAYS = 180;
export const PRODUCT_LABEL: Record<SupportProduct, string> = { enterprise: "Splunk Enterprise", universalForwarder: "Universal Forwarder" };

const SHIPPED: SupportTable = {
  asOf: shipped.asOf,
  origin: "shipped",
  enterprise: shipped.enterprise as Record<string, string>,
  universalForwarder: shipped.universalForwarder as Record<string, string>,
};

type HealthReport = { connector: string; supportTable?: Partial<SupportTable>; thresholds?: Record<string, number> };
const healthReports = (catalog: Catalog) =>
  (catalog.bundle.ingestionReport ?? []).filter((r) => r.connector === "health") as unknown as HealthReport[];

/** The table the build used (the newest of a merged catalog's builds), else the shipped one. */
export function supportTable(catalog: Catalog): SupportTable {
  const tables = healthReports(catalog).map((r) => r.supportTable).filter((t): t is Partial<SupportTable> => !!t && !!(t.enterprise || t.universalForwarder));
  if (!tables.length) return SHIPPED;
  const t = [...tables].sort((a, b) => String(b.asOf ?? "").localeCompare(String(a.asOf ?? "")))[0];
  return { asOf: t.asOf, origin: t.origin, enterprise: { ...(t.enterprise ?? {}) }, universalForwarder: { ...(t.universalForwarder ?? {}) } };
}

/** The warning threshold the build used, in days. */
export function supportWarningDays(catalog: Catalog): number {
  for (const r of healthReports(catalog)) {
    const v = r.thresholds?.supportEndsWarningDays;
    if (typeof v === "number" && Number.isFinite(v)) return v;
  }
  return DEFAULT_SUPPORT_WARNING_DAYS;
}

/** The day the build judged health on (its health report's "as of"): replayed recordings are
 * judged as of their recording, as the versionEndOfSupport findings are. Else the build time. */
export function supportAsOf(catalog: Catalog): string | undefined {
  const times = healthReports(catalog)
    .map((r) => /as of (\S+)/.exec(String((r as { message?: string }).message ?? ""))?.[1])
    .filter((t): t is string => !!t && Number.isFinite(Date.parse(t)));
  return times.sort().at(-1) ?? catalog.bundle.generatedAt;
}

export function majorMinor(version: string | undefined): string | undefined {
  const m = /^\s*(\d+)\.(\d+)/.exec(version ?? "");
  return m ? `${Number(m[1])}.${Number(m[2])}` : undefined;
}

/** Roles of a full Splunk Enterprise install (a heavy forwarder is one). */
const ENTERPRISE_ROLES = new Set([
  "Search head", "SHC captain", "SHC member", "SHC deployer", "Indexer", "Cluster manager", "Cluster peer", "License manager",
  "Monitoring console", "Deployment server", "Stream app", "Receives HEC", "Syslog server", "Heavy forwarder", "Light forwarder", "Splunk server",
]);

/** Which table a server's version is read in; undefined for Splunk Cloud and what is not Splunk (SOAR, UBA, Edge Processor). */
export function supportProduct(row: ServerRow, cloud: Set<string>): SupportProduct | undefined {
  if (row.roles.includes("Splunk Cloud")) return undefined;
  // A Splunk Cloud stack's own servers (a forwarder sending to it is the customer's).
  if (row.objects.length && row.objects.every((o) => cloud.has(o.instance) && (o.type === "splunkServer" || o.type === "instance"))) return undefined;
  if (row.roles.some((r) => ENTERPRISE_ROLES.has(r))) return "enterprise";
  if (row.roles.includes("Universal forwarder")) return "universalForwarder";
  if (row.roles.includes("Deployment client")) return "enterprise"; // its package is not the forwarder's
  return undefined;
}

const DAY = 86_400_000;

const vkey = (v: string) => v.split(".").map(Number);
/** a < b for major.minor strings, numerically (10.0 is newer than 9.4). */
function olderRelease(a: string, b: string): boolean {
  const [x, y] = [vkey(a), vkey(b)];
  return x[0] !== y[0] ? x[0] < y[0] : x[1] < y[1];
}

/** The oldest release a product's table lists, when ``release`` is older still (its support ended no later). */
export function olderThanTable(entries: Record<string, string>, release: string): string | undefined {
  if (entries[release]) return undefined;
  const listed = Object.keys(entries).filter((v) => /^\d+\.\d+$/.test(v));
  if (!listed.length) return undefined;
  const oldest = listed.reduce((a, b) => (olderRelease(b, a) ? b : a));
  return olderRelease(release, oldest) ? oldest : undefined;
}

/** The calendar day of a build time as the check takes it (as_of.date(): the date written
 * in the time, in its own offset), so the two count the same days. */
function dayOf(at: string | undefined): string {
  const d = /^\d{4}-\d{2}-\d{2}/.exec(at ?? "")?.[0];
  return d && Number.isFinite(Date.parse(`${d}T00:00:00Z`)) ? d : new Date().toISOString().slice(0, 10);
}

/** A server's support state on the day of the build: whole calendar days, as the versionEndOfSupport check counts them. */
export function supportOf(row: ServerRow, table: SupportTable, builtAt: string | undefined, warningDays: number, cloud: Set<string>): Support | undefined {
  const product = supportProduct(row, cloud);
  const release = majorMinor(row.version);
  if (!product || !release) return undefined;
  const older = olderThanTable(table[product], release);
  const ends = table[product][release] ?? (older ? table[product][older] : undefined);
  if (!ends) return { product, release, state: "unknown" };
  const days = Math.round((Date.parse(`${ends}T00:00:00Z`) - Date.parse(`${dayOf(builtAt)}T00:00:00Z`)) / DAY);
  const state: SupportState = older || days < 0 ? "past" : days <= warningDays ? "soon" : "ok";
  return { product, release, ends, state, days, ...(older ? { olderThan: older } : {}) };
}

/** The ids of the Splunk Cloud stacks. */
export const cloudStacks = (catalog: Catalog) => new Set(catalog.bundle.instances.filter((i) => i.kind === "splunkCloud").map((i) => i.id));

export const SUPPORT_LABEL: Record<SupportState, string> = { past: "Out of support", soon: "Support ends soon", ok: "Supported", unknown: "Not in the table" };

/** A cell's words: the date, and how far it is. */
export function supportText(s: Support): string {
  if (!s.ends) return "not in the table";
  if (s.olderThan) return `by ${s.ends} (older than ${s.olderThan})`;
  if (s.days === undefined) return s.ends;
  if (s.days < 0) return `${s.ends} (ended)`;
  return `${s.ends} (in ${s.days.toLocaleString()} day${s.days === 1 ? "" : "s"})`;
}

/** Per version shown in the chart: its support state (the worst of its servers'). */
export function versionStates(rows: ServerRow[], support: (r: ServerRow) => Support | undefined): Map<string, SupportState> {
  const rank: Record<SupportState, number> = { past: 3, soon: 2, ok: 1, unknown: 0 };
  const out = new Map<string, SupportState>();
  for (const r of rows) {
    if (!r.version) continue;
    const s = support(r);
    if (!s) continue;
    const was = out.get(r.version);
    if (!was || rank[s.state] > rank[was]) out.set(r.version, s.state);
  }
  return out;
}
