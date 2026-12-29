/**
 * What each part of a build did (bundle.ingestionReport), in words: the part's name as
 * the Build page shows it, read / skipped / failed, objects found, time taken, why.
 */
import type { CatalogBundle } from "../generated/catalog";
import { PRODUCT_LABELS } from "./labels";
import { PART_GROUPS } from "./splunkBuild";
import { propLabel } from "./propertyFormat";

type Report = NonNullable<CatalogBundle["ingestionReport"]>[number];

export interface PartRow {
  connector: string;
  area: string;
  part: string;
  status: "ok" | "partial" | "skipped" | "failed";
  objects?: number;
  seconds?: number;
  reason?: string;
  instance?: string;
}

const PART_LABEL = new Map(PART_GROUPS.flatMap((g) => g.parts.map((p) => [p.id, p.label] as const)));
// Parts that read another app rather than a product of their own.
const AREAS: Record<string, string> = { splunkbase: "Splunkbase Version Catalog" };
const PROCESSING: Record<string, string> = {
  lineage: "SPL lineage",
  resolver: "Resolving references",
  health: "Health and usage",
  merge: "Merging instances",
  governance: "Governance (classifications, access)",
  annotations: "Annotations",
};

export const STATUS_WORDS: Record<PartRow["status"], string> = {
  ok: "Read",
  partial: "Partly read",
  skipped: "Skipped",
  failed: "Failed",
};

export function partRows(reports: Report[]): PartRow[] {
  return reports.map((r) => {
    const [prefix, ...rest] = r.connector.split(".");
    const sub = rest.join(".");
    let area: string;
    let part: string;
    if (prefix === "splunk") {
      area = "Splunk";
      part = PART_LABEL.get(sub) ?? propLabel(sub);
    } else if (!sub) {
      area = "Processing";
      part = PROCESSING[prefix] ?? propLabel(prefix);
    } else {
      area = AREAS[prefix] ?? PRODUCT_LABELS[prefix as keyof typeof PRODUCT_LABELS] ?? propLabel(prefix);
      part = propLabel(sub);
    }
    const counts = r.counts ?? {};
    const objects = counts.entities ?? (Object.keys(counts).length ? Object.values(counts).reduce((a, b) => a + b, 0) : undefined);
    return {
      connector: r.connector,
      area,
      part,
      status: r.status,
      objects,
      seconds: (r as { durationSecs?: number }).durationSecs,
      reason: r.message,
      instance: r.instance,
    };
  });
}

/**
 * "54 parts read, 3 skipped, 1 failed".
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function coverageSummary(rows: PartRow[]): string {
  const n = (s: PartRow["status"]) => rows.filter((r) => r.status === s).length;
  const parts = [`${n("ok")} read`];
  if (n("partial")) parts.push(`${n("partial")} partly read`);
  if (n("skipped")) parts.push(`${n("skipped")} skipped`);
  if (n("failed")) parts.push(`${n("failed")} failed`);
  return parts.join(", ");
}

export type BuildOutcome = "succeeded" | "partial" | "partsFailed";

export const OUTCOME_WORDS: Record<BuildOutcome, string> = {
  succeeded: "Succeeded",
  partial: "Succeeded, some parts only partly read",
  partsFailed: "Finished, some parts failed",
};

/** The last build in brief: how it ended, how long it took, what it found. */
export interface BuildSummary {
  outcome: BuildOutcome;
  /** When the catalog was built. */
  at: string;
  /** Seconds the whole build took, when known. */
  seconds?: number;
  /** Builds merged into this catalog (more than 1: the time is theirs and the merge's). */
  builds: number;
  /** True when ``seconds`` adds up the parts' times (no time recorded for the whole build). */
  partsTime: boolean;
  parts: number;
  counts: Record<PartRow["status"], number>;
  objects: number;
}

export function buildSummary(bundle: Pick<CatalogBundle, "generatedAt" | "ingestionReport" | "build" | "entities">, rows = partRows(bundle.ingestionReport ?? [])): BuildSummary {
  const counts = { ok: 0, partial: 0, skipped: 0, failed: 0 };
  for (const r of rows) counts[r.status]++;
  const timed = rows.filter((r) => typeof r.seconds === "number");
  const whole = bundle.build?.durationSecs;
  return {
    // Skipped parts are usually products not installed or not visible: not a failure.
    outcome: counts.failed ? "partsFailed" : counts.partial ? "partial" : "succeeded",
    at: bundle.generatedAt,
    seconds: typeof whole === "number" ? whole : timed.length ? timed.reduce((a, r) => a + (r.seconds ?? 0), 0) : undefined,
    builds: bundle.build?.builds ?? 1,
    partsTime: typeof whole !== "number" && timed.length > 0,
    parts: rows.length,
    counts,
    objects: bundle.entities.length,
  };
}
