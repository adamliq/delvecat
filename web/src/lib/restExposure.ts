/**
 * REST definitions (restmap.conf) and the Splunk Web rules (web.conf [expose:*]) that
 * expose them, as the build collected and matched them per stack: the rows of the combined
 * table (one per relationship, and one per unmatched record), the two record views, and
 * each stack's coverage. A matching rule documents configured proxy access; actual access
 * also depends on the running handler, authentication and authorisation.
 */
import type { CatalogBundle, Entity, Instance } from "../generated/catalog";

export const REST_TYPE = "restDefinition";
export const WEB_TYPE = "webExposeRule";
export type MatchStatus = "exact" | "wildcard" | "noWebMatch" | "noRestDefinition" | "indeterminate";
export const STATUS_LABELS: Record<MatchStatus, string> = {
  exact: "Exact match",
  wildcard: "Wildcard match",
  noWebMatch: "No observed Web match",
  noRestDefinition: "Web rule without observed REST definition",
  indeterminate: "Indeterminate",
};
export const COVERAGE_LABELS: Record<string, string> = {
  complete: "complete for the visible scope",
  empty: "empty",
  partial: "partial",
  denied: "denied",
  unavailable: "unavailable",
  failed: "failed",
};

/** A relationship row as the build stored it on the objects. */
interface StoredRow {
  status: MatchStatus;
  reason?: string;
  restId?: string;
  restApp?: string;
  restStanza?: string;
  path?: string;
  expression?: string;
  member?: string;
  handler?: { app: string; stanza: string; id?: string };
  webId?: string;
  webApp?: string;
  webStanza?: string;
  pattern?: string;
  methods?: string[];
  methodSource?: string;
  crossApp?: boolean;
}

export interface ExposureRow extends StoredRow {
  key: string;
  stack: string;
  stackName: string;
  methods: string[];
  coverage: string;
}

export interface SourceCoverage {
  status: string;
  endpoint?: string;
  scope?: string;
  rows?: number;
  pages?: number;
  observedAt?: string;
  respondedBy?: string;
  warnings?: string[];
  error?: string;
}

export interface StackCoverage {
  stack: string;
  stackName: string;
  snapshotId?: string;
  observedAt?: string;
  /** The previous successful snapshot is shown: this build's attempt failed. */
  carried: boolean;
  lastAttempt?: { observedAt?: string; failed?: string[]; sources?: Record<string, SourceCoverage> };
  sources: Record<string, SourceCoverage>;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

/** Each stack's collection result (stacks that ran the part). */
export function stackCoverage(bundle: Pick<CatalogBundle, "instances">): StackCoverage[] {
  return (bundle.instances ?? []).flatMap((i: Instance) => {
    const r = ((i.properties ?? {}) as Record<string, unknown>).restExposure as Record<string, unknown> | undefined;
    if (!r) return [];
    return [{
      stack: i.id,
      stackName: i.name ?? i.id,
      snapshotId: r.snapshotId as string | undefined,
      observedAt: r.observedAt as string | undefined,
      carried: r.carried === true,
      lastAttempt: r.lastAttempt as StackCoverage["lastAttempt"],
      sources: (r.sources ?? {}) as Record<string, SourceCoverage>,
    }];
  });
}

const coverageText = (c: StackCoverage | undefined) =>
  c ? `restmap.conf ${c.sources.restmap?.status ?? "unknown"} · web.conf ${c.sources.web?.status ?? "unknown"}${c.carried ? " (previous snapshot)" : ""}` : "not collected";

/** The combined table: every relationship row, and a row for each unmatched record. */
export function exposureRows(bundle: Pick<CatalogBundle, "instances" | "entities">): ExposureRow[] {
  const cov = new Map(stackCoverage(bundle).map((c) => [c.stack, c]));
  const names = new Map((bundle.instances ?? []).map((i) => [i.id, i.name ?? i.id]));
  const out: ExposureRow[] = [];
  for (const e of bundle.entities) {
    if (e.type !== REST_TYPE && e.type !== WEB_TYPE) continue;
    const rows = (props(e).exposure as StoredRow[] | undefined) ?? [];
    rows.forEach((r, n) => {
      // A match is stored on both objects: list it once, from the REST side.
      if (e.type === WEB_TYPE && r.restId) return;
      out.push({
        ...r,
        key: `${e.id}#${n}`,
        stack: e.instance,
        stackName: names.get(e.instance) ?? e.instance,
        methods: r.methods ?? [],
        coverage: coverageText(cov.get(e.instance)),
      });
    });
  }
  return out;
}

export interface Filters {
  stack?: string;
  /** Either the REST or the Web app. */
  app?: string;
  method?: string;
  status?: string;
}

export function filterRows(rows: ExposureRow[], f: Filters): ExposureRow[] {
  return rows.filter((r) =>
    (!f.stack || r.stack === f.stack)
    && (!f.app || r.restApp === f.app || r.webApp === f.app)
    && (!f.method || r.methods.includes(f.method))
    && (!f.status || r.status === f.status));
}

export interface Counts {
  definitions: number;
  rules: number;
  relationships: number;
  matches: number;
}

/** Distinct definitions and rules, apart from the rows relating them. */
export function counts(rows: ExposureRow[]): Counts {
  const defs = new Set<string>();
  const rules = new Set<string>();
  for (const r of rows) {
    if (r.restId) defs.add(r.restId);
    if (r.webId) rules.add(r.webId);
  }
  return {
    definitions: defs.size,
    rules: rules.size,
    relationships: rows.length,
    matches: rows.filter((r) => r.status === "exact" || r.status === "wildcard").length,
  };
}

/** The values a filter offers. */
export function choices(rows: ExposureRow[]): { apps: string[]; methods: string[]; stacks: [string, string][] } {
  const apps = new Set<string>();
  const methods = new Set<string>();
  const stacks = new Map<string, string>();
  for (const r of rows) {
    if (r.restApp) apps.add(r.restApp);
    if (r.webApp) apps.add(r.webApp);
    r.methods.forEach((m) => methods.add(m));
    stacks.set(r.stack, r.stackName);
  }
  return { apps: [...apps].sort(), methods: [...methods].sort(), stacks: [...stacks.entries()].sort((a, b) => a[1].localeCompare(b[1])) };
}

/** The filtered rows with their source evidence: each row's REST and Web records (their
 * settings as collected) and the coverage of the stack's snapshot. */
export function evidence(bundle: Pick<CatalogBundle, "instances" | "entities" | "generatedAt">, rows: ExposureRow[]): Record<string, unknown> {
  const byId = new Map(bundle.entities.filter((e) => e.type === REST_TYPE || e.type === WEB_TYPE).map((e) => [e.id, e]));
  const record = (id?: string) => {
    const e = id ? byId.get(id) : undefined;
    if (!e) return undefined;
    const { exposure: _exposure, ...rest } = props(e);
    void _exposure;
    return { id: e.id, stanza: e.name, app: e.app, owner: e.owner, disabled: e.disabled ?? false, properties: rest };
  };
  const stacks = [...new Set(rows.map((r) => r.stack))];
  return {
    kind: "delvecat REST definitions and Splunk Web exposure",
    note: "A matching rule documents configured proxy access through Splunk Web; actual access also depends on the running handler, authentication and authorisation.",
    catalogGeneratedAt: bundle.generatedAt,
    coverage: stackCoverage(bundle).filter((c) => stacks.includes(c.stack)),
    rows: rows.map(({ key: _key, ...r }) => ({ ...r, rest: record(r.restId), web: record(r.webId), handlerRecord: record(r.handler?.id) })),
  };
}

/** "3 hours", "2 days": how old a snapshot is. */
export function age(iso: string | undefined, now = Date.now()): string {
  if (!iso) return "unknown";
  const s = Math.max(0, (now - Date.parse(iso)) / 1000);
  if (!Number.isFinite(s)) return "unknown";
  const [n, unit] = s < 3600 ? [Math.round(s / 60), "minute"] : s < 172800 ? [Math.round(s / 3600), "hour"] : [Math.round(s / 86400), "day"];
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}
