/**
 * Streaming metric alerts (metric_alerts.conf, the ingestion's metricAlerts part): their
 * settings as the catalog keeps them, the metric alerts on an index, and how a trigger
 * reads in words. Actions are kept by name only (never their settings).
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

export const METRIC_ALERT = "metricAlert";

export interface MetricAlertTrigger {
  thresholdCount?: number;
  thresholdPeriod?: string;
  thresholdMode?: string;
  suppress?: string;
  expires?: string;
  maxTracked?: number;
  evaluationPerGroup?: boolean;
  actionPerGroup?: boolean;
}

export interface MetricAlertSettings {
  metricIndexes: string[];
  /** values of metric_indexes that were not an index name or wildcard (left out) */
  unreadIndexes: number;
  filter?: string;
  groupby: string[];
  condition?: string;
  trigger: MetricAlertTrigger;
  actions: string[];
  truncated: string[];
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

/** A metric alert's settings, every list there (an odd or older catalog may lack some). */
export function metricAlertSettings(e: Entity): MetricAlertSettings {
  const p = (e.properties ?? {}) as Record<string, unknown>;
  const t = p.trigger && typeof p.trigger === "object" ? (p.trigger as Record<string, unknown>) : {};
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
  const bool = (v: unknown) => (typeof v === "boolean" ? v : undefined);
  return {
    metricIndexes: strings(p.metricIndexes),
    unreadIndexes: num(p.unreadIndexes) ?? 0,
    filter: str(p.filter),
    groupby: strings(p.groupby),
    condition: str(p.condition),
    trigger: {
      thresholdCount: num(t.thresholdCount),
      thresholdPeriod: str(t.thresholdPeriod),
      thresholdMode: str(t.thresholdMode),
      suppress: str(t.suppress),
      expires: str(t.expires),
      maxTracked: num(t.maxTracked),
      evaluationPerGroup: bool(t.evaluationPerGroup),
      actionPerGroup: bool(t.actionPerGroup),
    },
    actions: strings(p.actions),
    truncated: strings(p.truncated),
  };
}

/** When the alert fires, as a sentence start: "Fires when the condition is met 3 times in 5m",
 * "Fires each time the condition is met". A threshold of 1 (Splunk's default) fires on every
 * evaluation that meets the condition, not only the first ever. */
export function triggerWords(t: MetricAlertTrigger): string {
  const met = "the condition is met";
  if (t.thresholdCount !== undefined && (t.thresholdCount !== 1 || t.thresholdPeriod)) {
    const n = t.thresholdCount === 1 ? "once" : `${t.thresholdCount.toLocaleString()} times`;
    return `Fires when ${met} ${n}${t.thresholdPeriod ? ` in ${t.thresholdPeriod}` : ""}`;
  }
  if (t.thresholdMode === "once") return `Fires only the first time ${met}`;
  if (t.thresholdCount === 1 || t.thresholdMode === "always") return `Fires each time ${met}`;
  return `Fires each time ${met} (Splunk's default)`;
}

/** The metric alerts that read an index, enabled first, then by name. */
export function metricAlertsOn(catalog: Catalog, index: Entity): Entity[] {
  const out: Entity[] = [];
  catalog.eachEdgeOfType(index.id, false, "reads", (_e, o) => { if (o?.type === METRIC_ALERT) out.push(o); });
  return [...new Set(out)].sort((a, b) => Number(!!a.disabled) - Number(!!b.disabled) || a.name.localeCompare(b.name));
}
