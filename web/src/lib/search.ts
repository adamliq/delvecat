import { sortSteps } from "./sliced";
import { useEffect, useState } from "react";
import { SEARCH_ROLE_NAMES, searchRoles } from "./searchRoles";
import { WordIndex, splitWords } from "./wordIndex";
import type { Entity } from "../generated/catalog";
import { effectiveDescription } from "./annotate";
import { dataModelColumns } from "./dataModels";
import { lookupColumns } from "./lookups";
import { OBSERVED_TYPES, typeLabel } from "./labels";
import { filterFacet } from "./tuning";

/** Field names an object holds: a lookup's or collection's, or a data model's. */
const columnsOf = (e: Entity): string[] =>
  e.type === "dataModel" ? dataModelColumns(e)
    // Data Management datasets: their fields and types (fieldSchema).
    : e.type === "dmCatalogObject" ? Object.keys(((e.properties ?? {}) as { fields?: Record<string, unknown> }).fields ?? {})
    // A data model dataset: its fields (its own and inherited), less the event basics.
    : e.type === "dataModelDataset" ? (((e.properties ?? {}) as { fields?: string[] }).fields ?? []).filter((f) => !["_time", "host", "source", "sourcetype"].includes(f))
    : lookupColumns(e);

/** How an LDAP strategy, SAML configuration, identity group or user signs people in:
 * "LDAP", "SAML", "Splunk" (local accounts) or "Scripted". */
export function authMethodOf(e: Entity): string | undefined {
  const p = (e.properties ?? {}) as { provider?: string; authType?: string };
  const raw = e.type === "authStrategy" || e.type === "authGroup" ? p.provider ?? (e.type === "authStrategy" ? "LDAP" : undefined) : e.type === "user" ? p.authType : undefined;
  if (!raw) return undefined;
  const v = String(raw).toLowerCase();
  if (v === "ldap") return "LDAP";
  if (v === "saml") return "SAML";
  if (v === "scripted") return "Scripted";
  return v === "splunk" ? "Splunk" : String(raw);
}

/** Facets offered on the search page; each maps an entity to zero or more values. */
/** A SOAR playbook's text property, as a facet value. */
function soarPlaybookProp(e: Entity, key: string): string[] {
  if (e.type !== "soarPlaybook") return [];
  const v = (e.properties as Record<string, unknown> | undefined)?.[key];
  return typeof v === "string" && v ? [v] : [];
}

const RBA_ROLE_NAMES: Record<string, string> = { riskOnly: "Risk rule (risk only)", riskAndFinding: "Risk rule and finding", incidentRule: "Finding-based detection (incident rule)" };
interface RiskProps { createsRisk?: boolean; riskObjects?: { type?: string | null; score?: number | null }[]; threatObjects?: { type?: string | null }[] }
const riskOf = (e: Entity) => (e.properties ?? {}) as RiskProps;

/** A risk score's band, for the Risk score filter. */
export function scoreBand(score: number | null | undefined): string {
  if (!score) return "0 or no score";
  if (score < 40) return "1 to 39";
  if (score < 80) return "40 to 79";
  return "80 and over";
}

export const FACETS = {
  type: (e: Entity) => [e.type],
  product: (e: Entity) => [e.product],
  instance: (e: Entity) => [e.instance],
  app: (e: Entity) => (e.app ? [e.app] : []),
  domain: (e: Entity) => (e.annotations?.domain ? [e.annotations.domain] : []),
  dataProduct: (e: Entity) => e.annotations?.dataProducts ?? [],
  owner: (e: Entity) => e.annotations?.owners ?? [],
  tag: (e: Entity) => e.annotations?.tags ?? [],
  classification: (e: Entity) => e.annotations?.classifications ?? [],
  term: (e: Entity) => e.annotations?.glossaryTerms ?? [],
  sharing: (e: Entity) => (e.sharing ? [e.sharing] : []),
  status: (e: Entity) => [e.disabled ? "disabled" : "enabled"],
  // Hosts and sources seen in the data are not configured objects: Home leaves them out of
  // its description share, so this filter does too.
  documented: (e: Entity) => (OBSERVED_TYPES.has(e.type) ? [] : [effectiveDescription(e) ? "yes" : "no"]),
  health: (e: Entity) => (e.health ? [e.health.status] : []),
  sensitivity: (e: Entity) => {
    const cs = ((e.governance as { classifications?: { sensitive: boolean; derived: boolean }[] } | undefined)?.classifications ?? []).filter((c) => c.sensitive);
    if (!cs.length) return [];
    return [cs.some((c) => !c.derived) ? "sensitive" : "sensitive (derived)"];
  },
  command: (e: Entity) => e.lineage?.commands ?? [],
  // Risk-based alerting: the kinds of risk and threat objects a search's risk action names,
  // and its risk scores.
  riskObject: (e: Entity) => {
    const p = riskOf(e);
    if (!p.createsRisk) return [];
    const objects = p.riskObjects ?? [];
    return objects.length ? [...new Set(objects.map((o) => o.type || "(no type)"))] : ["no risk object"];
  },
  threatObject: (e: Entity) => (riskOf(e).createsRisk ? [...new Set((riskOf(e).threatObjects ?? []).map((o) => o.type || "(no type)"))] : []),
  // ESCU tuning: the state of a detection's filter macro (tuning.ts), and its analytic stories.
  filterMacro: filterFacet,
  analyticStory: (e: Entity) => {
    const v = (e.properties as { analyticStories?: unknown } | undefined)?.analyticStories;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && !!x) : [];
  },
  detectionType: (e: Entity) => {
    const t = (e.properties as { detectionType?: string } | undefined)?.detectionType;
    return t ? [t === "eventBased" ? "Event-based" : t === "findingBased" ? "Finding-based" : t] : [];
  },
  drilldown: (e: Entity) => {
    const p = e.properties as { createsNotable?: boolean; drilldowns?: { disabled?: boolean }[] } | undefined;
    if (!p?.createsNotable || e.disabled) return [];
    return [p.drilldowns?.some((d) => !d.disabled) ? "has drilldown" : "no drilldown"];
  },
  // ES drilldown searches by their name (action.notable.param.drilldown_searches): which
  // detections offer a drilldown of that name.
  drilldownName: (e: Entity) => {
    const ds = (e.properties as { drilldowns?: { name?: string | null }[] } | undefined)?.drilldowns;
    return Array.isArray(ds) ? [...new Set(ds.map((d) => (d?.name ?? "").trim()).filter(Boolean))] : [];
  },
  searchRole: (e: Entity) => searchRoles(e).map((r) => SEARCH_ROLE_NAMES[r]),
  rbaRole: (e: Entity) => {
    const r = (e.properties as { rbaRole?: string } | undefined)?.rbaRole;
    return r ? [RBA_ROLE_NAMES[r] ?? r] : [];
  },
  riskScore: (e: Entity) => (riskOf(e).createsRisk ? [...new Set((riskOf(e).riskObjects ?? []).map((o) => scoreBand(o.score)))] : []),
  runFrom: (e: Entity) => (e.type === "adhocSearch" ? ((e.properties as { runFrom?: string[] } | undefined)?.runFrom ?? []) : []),
  inputType: (e: Entity) => {
    const k = e.type === "input" ? (e.properties as { kind?: string } | undefined)?.kind : undefined;
    return k ? [k] : [];
  },
  microsoftService: (e: Entity) => {
    const s = (e.properties as { microsoft?: { service?: string | null } } | undefined)?.microsoft?.service;
    return s ? [s] : [];
  },
  // Azure diagnostic settings (imported on the Build page): read by Splunk or not, and of what.
  azureStatus: (e: Entity) => {
    const v = e.type === "azureDiagnosticSetting" || e.type === "azureDiagnosticCategory" || e.type === "azureEventHub" ? (e.properties as { azureStatus?: string } | undefined)?.azureStatus : undefined;
    return v ? [v] : [];
  },
  azureResource: (e: Entity) => {
    const v = e.type === "azureDiagnosticSetting" || e.type === "azureDiagnosticCategory" || e.type === "azureResourceType" ? (e.properties as { resource?: string } | undefined)?.resource : undefined;
    return v ? [v] : [];
  },
  // Every Azure subscription a Microsoft add-on input names (by id), and a subscription itself.
  azureSubscription: (e: Entity) => {
    if (e.type === "azureSubscription") return [e.name];
    const ids = (e.properties as { microsoft?: { subscriptionIds?: unknown } } | undefined)?.microsoft?.subscriptionIds;
    return Array.isArray(ids) ? ids.filter((v): v is string => typeof v === "string") : [];
  },
  // Splunk Cloud IP allow list entries: the feature's use case, and how each came.
  allowlistFeature: (e: Entity) => {
    const v = e.type === "ipAllowlistSubnet" ? (e.properties as { useCase?: string } | undefined)?.useCase : undefined;
    return v ? [v] : [];
  },
  allowlistFrom: (e: Entity) => {
    const v = e.type === "ipAllowlistSubnet" ? (e.properties as { from?: unknown } | undefined)?.from : undefined;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  },
  microsoftAddOn: (e: Entity) => {
    const a = (e.properties as { microsoft?: { addOn?: string | null } } | undefined)?.microsoft?.addOn;
    return a ? [a] : [];
  },
  // SOAR playbooks: their type, trigger and repository (by name).
  playbookType: (e: Entity) => soarPlaybookProp(e, "playbookType"),
  playbookTrigger: (e: Entity) => soarPlaybookProp(e, "trigger"),
  playbookRepository: (e: Entity) => soarPlaybookProp(e, "repository"),
  authMethod: (e: Entity) => {
    const m = authMethodOf(e);
    return m ? [m] : [];
  },
  usage: (e: Entity) => (e.usage?.unused ? [e.usage.builtin ? "unused (built-in)" : "unused"] : []),
  missing: (e: Entity) => e.annotations?.missingProperties ?? [],
  quality: (e: Entity) => (!e.quality ? [] : e.quality.failed ? ["failing checks"] : ["all checks passing"]),
  issue: (e: Entity) => [
    ...(e.lineage?.unresolved?.length ? ["broken reference"] : []),
    ...(e.lineage?.implicitIndex ? ["no index specified"] : []),
    ...(e.lineage?.warnings?.some((w) => w.includes("could not parse")) ? ["unparseable"] : []),
  ],
} satisfies Record<string, (e: Entity) => string[]>;

/** Built-in facets plus any added per bundle (structured properties use "p.<id>"). */
/** Settings that ship with Splunk (time ranges, chart types, segmenters...): many, rarely
 * interesting, so Browse leaves them out unless asked. */
export const SETTING_TYPES = new Set(["timeRange", "visualization", "segmenter", "multikvTable", "fieldDefinition", "navMenu", "capability"]);
export const isBuiltinSetting = (e: Entity) =>
  SETTING_TYPES.has(e.type) && (e.properties as { builtin?: boolean } | undefined)?.builtin === true;

/** Filters on text an object holds (a word or phrase it contains), by URL key: the ES next
 * steps of a detection (action.notable.param.next_steps). */
export const TEXT_FILTERS = {
  steps: (e: Entity): string => {
    const v = (e.properties as { nextSteps?: unknown } | undefined)?.nextSteps;
    return typeof v === "string" ? v : "";
  },
} satisfies Record<string, (e: Entity) => string>;
export type TextFilter = keyof typeof TEXT_FILTERS;
export type TextFilters = Partial<Record<TextFilter, string>>;
const textNeedles = (texts: TextFilters) =>
  (Object.entries(texts) as [TextFilter, string | undefined][]).map(([k, v]) => [k, (v ?? "").trim().toLowerCase()] as const).filter(([, v]) => v);

export type Facet = string;
export type Filters = Partial<Record<Facet, string[]>>;
export type FacetFn = (e: Entity) => string[];
export type Sort = "relevance" | "name" | "type" | "updated" | "problems" | "used";

interface Doc {
  id: string;
  name: string;
  displayName: string;
  description: string;
  app: string;
  owner: string;
  tags: string;
  body: string;
  values: string;
  /** Field names of a lookup, KV Store collection or data model. */
  columns: string;
}

/** The fields of the word index, in order. */
const DOC_FIELDS = ["name", "displayName", "description", "app", "owner", "tags", "body", "values", "columns"] as const satisfies readonly (keyof Doc)[];

// Property keys already indexed (as body) or not worth searching.
const VALUE_SKIP = new Set(["nextSteps", "resourceGraphQuery", "search", "definition", "expression", "searches", "alertRecipients", "defaultRecipients", "sender", "observed", "datasets", "fields"]);
const MAX_VALUES = 60;
const DATE = /^\d{4}-\d{2}-\d{2}[T ]/;
/** Bulky settings of some types, shown in their own panel and kept out of value search
 * (where they would crowd out the values worth finding). */
const TYPE_VALUE_SKIP: Partial<Record<string, ReadonlySet<string>>> = {
  rsyslogConfig: new Set(["rules", "templates", "listeners", "globals", "globalLines", "rulesets", "lint", "notes", "includes"]),
  rsyslogDestination: new Set(["rules", "pathParts", "dynamic", "lint", "notes"]),
};

/** The properties of an object searched by value. An rsyslog destination keeps only what its
 * rules compare with (a host name finds the file its messages go to). */
export function searchableProperties(e: Entity): Record<string, unknown> {
  const p = (e.properties ?? {}) as Record<string, unknown>;
  const skip = TYPE_VALUE_SKIP[e.type];
  if (!skip) return p;
  const out = Object.fromEntries(Object.entries(p).filter(([k]) => !skip.has(k)));
  if (e.type === "rsyslogDestination" && Array.isArray(p.rules)) {
    const values: string[] = [];
    for (const r of p.rules as { filter?: { value?: unknown; conditions?: unknown } | null }[]) {
      const conds = r?.filter?.conditions;
      const conditions = Array.isArray(conds) ? (conds as ({ value?: unknown } | null)[]) : [];
      for (const f of [r?.filter, ...conditions]) {
        if (typeof f?.value === "string") values.push(f.value);
        else if (Array.isArray(f?.value)) values.push(...f.value.filter((v): v is string => typeof v === "string"));
      }
    }
    if (values.length) out.filterValues = values;
  }
  return out;
}

/** Short text values of an object's properties (tenant ids, buckets, servers, Event Hub
 * names...), so a value finds the objects that hold it. Long text and dates are left out. */
/** A value and its parts worth looking up whole: "10.9.0.1:9997" -> also "10.9.0.1";
 * "s3://acme-lake/raw" -> also "acme-lake". Lower-cased. */
export function valueKeys(value: string): string[] {
  const v = value.toLowerCase();
  const out = [v];
  const noScheme = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  if (noScheme !== v) out.push(noScheme);
  const host = noScheme.split("/")[0];
  if (host && host !== noScheme) out.push(host);
  const hostOnly = host.replace(/:\d+$/, "");
  if (hostOnly && hostOnly !== host) out.push(hostOnly);
  return out;
}

export function propertyValues(props: unknown, out: string[] = [], depth = 0): string[] {
  if (out.length >= MAX_VALUES || depth > 5 || props === null || props === undefined) return out;
  if (typeof props === "string") {
    if (props.length >= 2 && props.length <= 200 && !DATE.test(props)) out.push(props);
  } else if (Array.isArray(props)) {
    for (const v of props) propertyValues(v, out, depth + 1);
  } else if (typeof props === "object") {
    for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
      if (!VALUE_SKIP.has(k)) propertyValues(v, out, depth + 1);
    }
  }
  return out;
}

const drilldownSpl = (p: Record<string, unknown>): string[] =>
  Array.isArray(p.drilldowns) ? (p.drilldowns as { search?: unknown }[]).map((d) => d.search).filter((v): v is string => typeof v === "string") : [];
const drilldownNames = (p: Record<string, unknown>): string[] =>
  Array.isArray(p.drilldowns) ? (p.drilldowns as { name?: unknown }[]).map((d) => d?.name).filter((v): v is string => typeof v === "string") : [];

/** The text an object is indexed by (exported for measuring and tests). */
export function toDoc(e: Entity): Doc {
  const p = (e.properties ?? {}) as Record<string, unknown>;
  const a = e.annotations ?? {};
  const queries = Array.isArray(p.searches) ? (p.searches as { query?: string; ref?: string }[]).flatMap((s) => [s.query, s.ref]) : [];
  // ES drilldown SPL, so what a drilldown runs finds the detection.
  const ms = (p.microsoft ?? {}) as { resourceGraphQuery?: unknown };
  // Drilldowns by their name too (what the analyst sees on the finding).
  const drills = [...drilldownSpl(p), ...drilldownNames(p), typeof p.nextSteps === "string" ? p.nextSteps : undefined, typeof ms.resourceGraphQuery === "string" ? ms.resourceGraphQuery : undefined];
  // Email alert recipients and senders, so an address finds the alerts that write to it.
  const rec = { ...((p.defaultRecipients ?? {}) as object), ...((p.alertRecipients ?? {}) as object) };
  const addresses = Object.values(rec as Record<string, unknown>).flat().concat(p.sender ?? []);
  // A SOAR playbook's docstring: its words, however long.
  const body = [p.search, p.definition, p.expression, ...queries, ...drills, ...addresses, e.type === "soarPlaybook" ? p.docstring : undefined]
    .filter((v) => typeof v === "string")
    .join(" ");
  return {
    id: e.id,
    name: e.name,
    displayName: e.displayName ?? "",
    description: [a.description, e.description].filter(Boolean).join(" "),
    app: e.app ?? "",
    owner: [e.owner, ...(a.owners ?? [])].filter(Boolean).join(" "),
    tags: [...(a.tags ?? []), ...(a.classifications ?? []), ...(a.glossaryTerms ?? [])].join(" "),
    body,
    values: [...new Set(propertyValues(searchableProperties(e)))].join(" "),
    columns: columnsOf(e).join(" "),
  };
}

/** Objects whose name (or display name) is the query come first, then those whose name
 * starts with it, then the rest in their order: someone typing "main" wants the index
 * called main before the inputs that mention it. Stable within each group. */
export function byName(query: string, list: Entity[]): Entity[] {
  const q = query.trim().toLowerCase();
  if (!q) return list;
  const rank = (e: Entity) => {
    const names = [e.name, e.displayName].filter((n): n is string => !!n).map((n) => n.toLowerCase());
    return names.some((n) => n === q) ? 0 : names.some((n) => n.startsWith(q)) ? 1 : 2;
  };
  const groups: Entity[][] = [[], [], []];
  for (const e of list) groups[rank(e)].push(e);
  return groups.flat();
}

/** Why an object matched: the words found and the fields they were found in. */
export interface Match {
  terms: string[];
  fields: string[];
}

export interface SearchResult {
  results: Entity[];
  /** Per result id, why it matched (only for a text query). */
  matches: Map<string, Match>;
  /** For each facet: value → count, computed with every *other* active facet applied. */
  facets: Record<Facet, Map<string, number>>;
  /** True while the word index is still being built: only names, apps and descriptions
   * were matched (the page shows that, and searches again when the index is ready). */
  partial?: boolean;
  /** With ``hide``: how many objects match the search and filters but were left out. */
  hidden: number;
}

/** Objects added to the word index per step when it is built in the background: small
 * batches while the browser is idle, or steps with pauses where idle callbacks are missing. */
const INDEX_BATCH = 250;
const INDEX_STEP = 1000;

/** The objects a text query matches, in order, and why each matched. */
type Matched = { list: Entity[]; matches: Map<string, Match>; partial?: boolean };

/** The order of localeCompare, with one collator rather than one per comparison. */
const compare = new Intl.Collator().compare;
/** By name, names that start with neither a letter nor a digit after the others: Splunk's
 * internal objects (_internal, _audit) and file paths (/opt/splunk/...), so what a person
 * browsing looks for first, their own objects, comes first. */
const LEADS = /^[\p{L}\p{N}]/u;
const internal = (e: Entity) => (LEADS.test(e.displayName ?? e.name) ? 0 : 1);
const byDisplayName = (a: Entity, b: Entity) => internal(a) - internal(b) || compare(a.displayName ?? a.name, b.displayName ?? b.name);
/** ``list`` sorted in place as byDisplayName would, with each name compared once: the
 * distinct names are put in order, then objects by that position (a number). 266,000 objects
 * took 200 ms comparing names (and testing each one's first letter) at every step. */
function sortByDisplayName(list: Entity[]): Entity[] {
  const rank = new Map<string, number>();
  for (const e of list) rank.set(e.displayName ?? e.name, 0);
  let n = 0, prev: string | undefined;
  for (const name of [...rank.keys()].sort(compare)) {
    if (prev !== undefined && compare(prev, name) !== 0) n++;
    rank.set(name, n);
    prev = name;
  }
  // Names that start with neither a letter nor a digit come after every other.
  const keyed = list.map((e, i) => ({ e, k: internal(e) * (n + 1) + rank.get(e.displayName ?? e.name)!, i }));
  keyed.sort((a, b) => a.k - b.k || a.i - b.i);
  for (let i = 0; i < keyed.length; i++) list[i] = keyed[i].e;
  return list;
}
/** sortByDisplayName a slice at a time (for sortSteps' callers): the distinct names sorted
 * (fields share names: fewer than the objects), then objects by number. Compared by name for
 * every pair, 516,000 objects took 600 ms of the first visit to Browse. */
function* byDisplayNameSteps(list: Entity[]): Generator<void, Entity[]> {
  const rank = new Map<string, number>();
  for (let i = 0; i < list.length; i++) {
    rank.set(list[i].displayName ?? list[i].name, 0);
    if ((i & 0xffff) === 0xffff) yield;
  }
  const names = yield* sortSteps([...rank.keys()], compare);
  let n = 0;
  for (let i = 0; i < names.length; i++) {
    if (i && compare(names[i - 1], names[i]) !== 0) n++;
    rank.set(names[i], n);
    if ((i & 0xffff) === 0xffff) yield;
  }
  const keyed = list.map((e, i) => ({ e, k: internal(e) * (n + 1) + rank.get(e.displayName ?? e.name)!, i }));
  yield;
  const sorted = yield* sortSteps(keyed, (a, b) => a.k - b.k || a.i - b.i);
  return sorted.map((x) => x.e);
}
const HEALTH_RANK: Record<string, number> = { critical: 0, warning: 1 };
/** Critical first, then warnings, then the rest; by name within each. */
const byProblems = (a: Entity, b: Entity) =>
  (HEALTH_RANK[a.health?.status ?? ""] ?? 2) - (HEALTH_RANK[b.health?.status ?? ""] ?? 2) || byDisplayName(a, b);
/** How much an object is used: runs (scheduled, ad-hoc and views), then ad-hoc searches
 * naming it, then its users. */
const usedScore = (e: Entity): [number, number, number] => {
  const u = e.usage as { runs?: number; adhocSearches?: number; users?: number } | undefined;
  return [u?.runs ?? 0, u?.adhocSearches ?? 0, u?.users ?? 0];
};
const byUsed = (a: Entity, b: Entity) => {
  const x = usedScore(a), y = usedScore(b);
  return y[0] - x[0] || y[1] - x[1] || y[2] - x[2] || byDisplayName(a, b);
};
/** Count each of an object's values once. */
function tally(c: Map<string, number>, vs: string[]) {
  if (vs.length === 1) c.set(vs[0], (c.get(vs[0]) ?? 0) + 1);
  else if (vs.length > 1) for (const v of new Set(vs)) c.set(v, (c.get(v) ?? 0) + 1);
}

/** Positions of the filters that, ticked, show hidden built-in settings (SearchPage): those
 * count them too. */
const revealingFacets = (names: Facet[]): number[] =>
  names.flatMap((f, i) => (f === "type" || f === "origin" ? [i] : []));

/** Results in another order than by name or relevance (already in that order). */
function sortResults(results: Entity[], sort: Sort) {
  // By the type's label, as shown (and as the table's Type column sorts), not its id.
  if (sort === "type") {
    const labels = new Map<string, string>();
    const tl = (t: Entity["type"]) => labels.get(t) ?? labels.set(t, typeLabel(t)).get(t)!;
    results.sort((a, b) => compare(tl(a.type), tl(b.type)) || compare(a.name, b.name));
  }
  if (sort === "updated") results.sort((a, b) => compare(b.updatedAt ?? "", a.updatedAt ?? ""));
  if (sort === "problems") results.sort(byProblems);
  if (sort === "used") results.sort(byUsed);
}
function sortedFacets(names: Facet[], counts: Map<Facet, Map<string, number>>): Record<Facet, Map<string, number>> {
  const facets = {} as Record<Facet, Map<string, number>>;
  for (const f of names) facets[f] = new Map([...counts.get(f)!.entries()].sort((a, b) => b[1] - a[1] || compare(a[0], b[0])));
  return facets;
}

interface Browse {
  results: Entity[];
  facets: Record<Facet, Map<string, number>>;
  hidden: number;
  hiddenList: Entity[];
  /** Every facet's counts for the objects of each type (by facet position): ticking types
   * (the commonest filter) adds these up instead of counting every object again. */
  byType?: Map<string, Map<string, number>[]>;
}

export class EntitySearch {
  private readonly index?: WordIndex;
  /** A search over part of another's objects (one stack): it uses that one's word index,
   * so choosing a stack does not build (and hold) a second one. */
  private readonly within?: { parent: EntitySearch; ids: Set<string> };
  /** How many objects are in the word index (and the value map) so far. */
  private indexed = 0;
  private background: Promise<void> | null = null;
  /** Whole values (and their host:port / URL parts), lower-cased, to the objects holding them. */
  private readonly exact = new Map<string, Entity[]>();
  /** The last text match: changing filters or the sort keeps the query, and matching it again
   * is most of the work on large catalogs. */
  private lastMatch: { q: string; indexed: number; result: Matched; from?: Matched } | null = null;

  /** Browsing everything (no text, no filter), by what is hidden: counted ahead of time
   * (browseInBackground), as counting every facet of every object takes the most time. */
  private readonly browse = new Map<((e: Entity) => boolean) | undefined, Browse>();
  private browsing = new Map<((e: Entity) => boolean) | undefined, Promise<void>>();

  readonly facets: Record<Facet, FacetFn>;
  readonly facetNames: Facet[];

  constructor(private readonly entities: Entity[], extraFacets: Record<Facet, FacetFn> = {}, parent?: EntitySearch) {
    this.facets = { ...FACETS, ...extraFacets };
    this.facetNames = Object.keys(this.facets);
    if (parent) {
      this.within = { parent, ids: new Set(entities.map((e) => e.id)) };
      return;
    }
    // SPL and Splunk names use _, -, :, ., / and backticks as separators (splitWords).
    this.index = new WordIndex(DOC_FIELDS, { name: 4, displayName: 3, tags: 2, columns: 2, description: 1.5, values: 0.5 });
  }

  /** Index objects up to ``end`` (word index and whole values). */
  private indexTo(end: number) {
    const slice = this.entities.slice(this.indexed, end);
    for (const e of slice) {
      const d = toDoc(e);
      this.index!.add(DOC_FIELDS.map((f) => d[f]));
    }
    for (const e of slice) {
      for (const v of new Set(propertyValues(searchableProperties(e)).flatMap(valueKeys))) {
        const holders = this.exact.get(v);
        if (!holders) this.exact.set(v, [e]);
        else if (holders[holders.length - 1] !== e) holders.push(e);
      }
    }
    this.indexed = end;
  }

  /** True once every object is in the word index. */
  get ready(): boolean {
    if (this.within) return this.within.parent.ready;
    return this.indexed >= this.entities.length;
  }

  /**
   * Build the word index a step at a time, letting the page draw and respond in between
   * (large catalogs: seconds of work). Text searches made before it finishes complete the
   * rest at once, so their results are never partial. Without this, the index is built on
   * the first text search.
   */
  indexInBackground(): Promise<void> {
    if (this.within) return this.within.parent.indexInBackground();
    if (this.ready) return Promise.resolve();
    if (this.background) return this.background;
    return (this.background = new Promise((resolve) => {
      // Index only while the browser is idle, a small batch at a time, so clicks, typing
      // and drawing always come first (without idle callbacks: small steps with pauses).
      const idle = (globalThis as { requestIdleCallback?: (cb: (d: { timeRemaining(): number }) => void, o?: { timeout: number }) => number }).requestIdleCallback;
      // Then the index is put in its compact form, also in steps (a search first does it at once).
      let sealing: Generator<void, void> | undefined;
      const step = (deadline?: { timeRemaining(): number }) => {
        do {
          if (this.ready) {
            sealing ??= this.index!.sealSteps();
            if (sealing.next().done) return resolve();
            continue;
          }
          this.indexTo(Math.min(this.entities.length, this.indexed + (deadline ? INDEX_BATCH : INDEX_STEP)));
        } while (deadline && deadline.timeRemaining() > 8);
        if (idle) idle(step, { timeout: 1000 });
        else setTimeout(step, 10);
      };
      if (idle) idle(step, { timeout: 1000 });
      else setTimeout(step, 10);
    }));
  }

  private planned = false;

  /** The word index will be built in the background (after other work done on loading):
   * until it is, text searches match names, apps and descriptions rather than building it
   * all at once, and one starts it. */
  planIndex(): void {
    if (this.within) this.within.parent.planIndex();
    else this.planned = true;
  }

  /** Resolves when the word index is complete. */
  whenReady(): Promise<void> {
    return this.ready ? Promise.resolve() : this.indexInBackground();
  }

  /** While the background index is incomplete: every word must appear in the name, display
   * name, app or description (no waiting for the index). */
  private quickMatch(q: string): { list: Entity[]; matches: Map<string, Match> } {
    const words = splitWords(q.toLowerCase());
    const matches = new Map<string, Match>();
    const list = this.entities.filter((e) => {
      const name = `${e.name} ${e.displayName ?? ""}`.toLowerCase();
      const rest = `${e.app ?? ""} ${e.description ?? ""}`.toLowerCase();
      if (!words.every((w) => name.includes(w) || rest.includes(w))) return false;
      matches.set(e.id, { terms: words, fields: words.some((w) => name.includes(w)) ? ["name"] : ["description"] });
      return true;
    });
    return { list: byName(q, list), matches };
  }

  /** How many objects there are to search. */
  get size(): number {
    return this.entities.length;
  }

  private matching(query: string): Matched {
    const q = query.trim();
    if (this.within) {
      if (!q) return { list: this.entities, matches: new Map() };
      const { parent, ids } = this.within;
      const last = this.lastMatch;
      const r = parent.matching(q);
      if (last && last.q === q && last.indexed === parent.indexed && last.from === r) return last.result;
      const result: Matched = { list: r.list.filter((e) => ids.has(e.id)), matches: r.matches, ...(r.partial ? { partial: true } : {}) };
      this.lastMatch = { q, indexed: parent.indexed, result, from: r };
      return result;
    }
    const last = this.lastMatch;
    if (last && last.q === q && last.indexed === this.indexed) return last.result;
    const result = this.matchingUncached(q);
    this.lastMatch = { q, indexed: this.indexed, result };
    return result;
  }

  private matchingUncached(query: string): Matched {
    const q = query.trim();
    const matches = new Map<string, Match>();
    if (!q) return { list: this.entities, matches };
    if (!this.ready && (this.background || this.planned)) {
      void this.indexInBackground(); // asked for now: start it if it was waiting its turn
      return { ...this.quickMatch(q), partial: true };
    }
    if (!this.ready) this.indexTo(this.entities.length);
    // A query that is exactly a value an object holds (an IP, a tenant id, a bucket) ranks
    // those objects first: word search splits such values into pieces.
    const exact = this.exact.get(q.toLowerCase()) ?? [];
    for (const e of exact) matches.set(e.id, { terms: [q], fields: ["values"] });
    const hits = this.index!.search(q);
    for (const h of hits) {
      const id = this.entities[h.doc].id;
      if (!matches.has(id)) matches.set(id, h.match);
    }
    const words = byName(q, hits.map((h) => this.entities[h.doc]));
    if (!exact.length) return { list: words, matches };
    const seen = new Set(exact.map((e) => e.id));
    // Names still come first: "main" is the index main before the inputs that send to it.
    return { list: byName(q, [...exact, ...words.filter((e) => !seen.has(e.id))]), matches };
  }

  /** The first ``limit`` objects for a text query, in the order query() lists them, without
   * the filter counts (suggestions as you type). */
  suggest(query: string, limit: number): Entity[] {
    return query.trim() ? this.matching(query).list.slice(0, limit) : [];
  }

  /** Whether query() would list everything (no text, no filter, by name): what
   * browseInBackground counts ahead. */
  isEverything(query: string, filters: Filters = {}, sort: Sort = "relevance", texts: TextFilters = {}): boolean {
    return !query.trim() && !this.facetNames.some((f) => filters[f]?.length) && !textNeedles(texts).length && (sort === "relevance" || sort === "name");
  }

  /** Whether browsing everything has been counted (query() answers it at once). */
  browseReady(hide?: (e: Entity) => boolean): boolean {
    return this.browse.has(hide);
  }

  /** Work the facets need done first (CatalogContext: the risk map, a slice at a time), else
   * counting would do it in one go; ``soon``: someone is waiting. */
  private prerequisite?: (soon: boolean) => Promise<unknown>;
  setPrerequisite(fn: (soon: boolean) => Promise<unknown>): void {
    this.prerequisite = fn;
  }

  private readonly hurried = new Set<((e: Entity) => boolean) | undefined>();

  /** Count browsing everything ahead of time, a slice at a time while the browser is idle,
   * so opening Search with no query is quick on large catalogs. ``hurry``: someone is
   * waiting for it (Search opened first): count in slices of about 40 ms one after the
   * other instead of only when idle, so the page still responds. */
  browseInBackground(hide?: (e: Entity) => boolean, hurry = false): Promise<void> {
    if (this.browse.has(hide)) return Promise.resolve();
    if (hurry) this.hurried.add(hide);
    let running = this.browsing.get(hide);
    if (running) {
      if (hurry) void this.prerequisite?.(true);
      return running;
    }
    const before = this.prerequisite?.(hurry);
    const fns = this.facetNames.map((f) => this.facets[f]);
    const revealing = revealingFacets(this.facetNames);
    const byType = new Map<string, Map<string, number>[]>();
    const results: Entity[] = [];
    const hiddenList: Entity[] = [];
    let i = 0;
    let sorting: Generator<void, Entity[]> | undefined;
    const idle = (globalThis as { requestIdleCallback?: (cb: (d: { timeRemaining(): number }) => void, o?: { timeout: number }) => number }).requestIdleCallback;
    running = new Promise<void>((resolve) => {
      const step = (deadline?: { timeRemaining(): number }) => {
        if (this.browse.has(hide)) return resolve(); // counted meanwhile by a query
        const hurry = this.hurried.has(hide);
        const until = performance.now() + 40;
        do {
          const end = Math.min(this.entities.length, i + INDEX_BATCH * 4);
          for (; i < end; i++) {
            const e = this.entities[i];
            let tallies = byType.get(e.type);
            if (!tallies) byType.set(e.type, (tallies = fns.map(() => new Map())));
            // Hidden, still counted by type and origin: ticking either shows it (as in query()).
            if (hide?.(e)) { hiddenList.push(e); for (const k of revealing) tally(tallies[k], fns[k](e)); continue; }
            results.push(e);
            for (let k = 0; k < fns.length; k++) tally(tallies[k], fns[k](e));
          }
        } while (i < this.entities.length && (hurry ? performance.now() < until : deadline && deadline.timeRemaining() > 8));
        if (i < this.entities.length) {
          if (hurry || !idle) setTimeout(step, hurry ? 0 : 10); else idle(step, { timeout: 2000 });
          return;
        }
        // Then in name order, also a slice at a time (one sort of 266,000 names took 190 ms).
        sorting ??= byDisplayNameSteps(results);
        let sorted: Entity[] | undefined;
        for (;;) {
          const r = sorting.next();
          if (r.done) { sorted = r.value; break; }
          if (hurry ? performance.now() >= until : !deadline || deadline.timeRemaining() <= 8) break;
        }
        if (!sorted) {
          if (hurry || !idle) setTimeout(step, hurry ? 0 : 10); else idle(step, { timeout: 2000 });
          return;
        }
        for (let k = 0; k < sorted.length; k++) results[k] = sorted[k];
        this.browse.set(hide, { results, facets: this.merged([...byType.values()]), hidden: hiddenList.length, hiddenList, byType });
        this.hurried.delete(hide);
        resolve();
      };
      // After what the facets need (the risk map), itself worked out a slice at a time.
      const start = () => { if (idle) idle(step, { timeout: 2000 }); else setTimeout(step, 10); };
      if (before) void before.then(start, start); else start();
    });
    this.browsing.set(hide, running);
    return running;
  }

  /** Counts by facet position added up, sorted, by facet name. */
  private merged(groups: Map<string, number>[][]): Record<Facet, Map<string, number>> {
    const sums = this.facetNames.map((_, k) => {
      if (groups.length === 1) return groups[0][k];
      const m = new Map<string, number>();
      for (const g of groups) for (const [v, n] of g[k]) m.set(v, (m.get(v) ?? 0) + n);
      return m;
    });
    return sortedFacets(this.facetNames, new Map(this.facetNames.map((f, k) => [f, sums[k]])));
  }

  /** Only types ticked, no words: the browse list of those types, its counts added up from
   * the counts by type (no object counted again). */
  private byTypes(types: string[], ahead: Browse, sort: Sort): SearchResult | undefined {
    if (!ahead.byType) return undefined;
    const wanted = new Set(types);
    const results = ahead.results.filter((e) => wanted.has(e.type));
    const hidden = ahead.hiddenList.reduce((n, e) => n + (wanted.has(e.type) ? 1 : 0), 0);
    const facets = this.merged([...wanted].flatMap((t) => { const g = ahead.byType!.get(t); return g ? [g] : []; }));
    // A type's own counts leave out its filter: every type, as browsing everything.
    facets.type = ahead.facets.type;
    sortResults(results, sort);
    return { results, facets, matches: new Map(), hidden };
  }

  /** ``hide`` leaves objects out entirely (counts included), e.g. built-in settings; how
   * many matched but were left out is ``hidden``. */
  query(query: string, filters: Filters = {}, sort: Sort = "relevance", hide?: (e: Entity) => boolean, texts: TextFilters = {}): SearchResult {
    const everything = this.isEverything(query, filters, sort, texts);
    // Text filters leave out objects whose text does not contain the words (counts too).
    const needles = textNeedles(texts);
    const holds = (e: Entity) => needles.every(([k, v]) => TEXT_FILTERS[k](e).toLowerCase().includes(v));
    const ahead = everything ? this.browse.get(hide) : undefined;
    if (ahead) return { results: ahead.results.slice(), facets: ahead.facets, matches: new Map(), hidden: ahead.hidden };
    const onlyTypes = !query.trim() && !needles.length && filters.type?.length && this.facetNames.every((f) => f === "type" || !filters[f]?.length);
    const browsed = onlyTypes ? this.browse.get(hide) : undefined;
    const quick = browsed && this.byTypes(filters.type!, browsed, sort);
    if (quick) return quick;
    const matched = this.matching(query);
    const { matches } = matched;
    const active = this.facetNames.filter((f) => filters[f]?.length);
    const wanted = new Map(active.map((f) => [f, new Set(filters[f])]));
    const ok = (f: Facet, e: Entity) => {
      const want = wanted.get(f)!;
      return this.facets[f](e).some((v) => want.has(v));
    };

    // A facet's counts cover objects passing every *other* active filter. So each object
    // is checked against each active filter once: passing all, it counts for every facet;
    // failing exactly one, only for that facet; failing more, for none.
    // Counted by facet position (arrays, not a lookup by name per object and facet).
    const names = this.facetNames;
    const fns = names.map((f) => this.facets[f]);
    const tallies = names.map(() => new Map<string, number>());
    const at = new Map(names.map((f, i) => [f, i]));
    const revealing = revealingFacets(names);
    const results: Entity[] = [];
    const hiddenList: Entity[] = [];
    let hidden = 0;
    const effective = sort === "relevance" && !query.trim() ? "name" : sort;
    // Browsing by name with filters, once everything has been counted: that list is already
    // in name order (and says which objects are hidden), so filtering it needs no sort.
    const sorted = effective === "name" && !query.trim() && !matched.partial ? this.browse.get(hide) : undefined;
    const take = (e: Entity, isHidden: boolean) => {
      if (needles.length && !holds(e)) return;
      let failed: Facet | null = null;
      let fails = 0;
      for (const f of active) {
        if (!ok(f, e)) {
          failed = f;
          if (++fails > 1) break;
        }
      }
      if (isHidden) {
        if (fails === 0) { hidden++; if (everything) hiddenList.push(e); }
        // Ticking a setting type or an origin shows the built-in settings (SearchPage), so
        // those two filters count them, else the count beside a value would be short of what
        // ticking it lists. Every hidden object has a setting type: no other value changes.
        for (const i of revealing) if (fails === 0 || (fails === 1 && failed === names[i])) tally(tallies[i], fns[i](e));
      } else if (fails === 0) {
        results.push(e);
        for (let i = 0; i < fns.length; i++) tally(tallies[i], fns[i](e));
      } else if (fails === 1) {
        const i = at.get(failed!)!;
        tally(tallies[i], fns[i](e));
      }
    };
    if (sorted) {
      for (const e of sorted.results) take(e, false);
      for (const e of sorted.hiddenList) take(e, true);
    } else {
      for (const e of matched.list) take(e, hide !== undefined && hide(e));
    }
    const facets = sortedFacets(names, new Map(names.map((f, i) => [f, tallies[i]])));

    if (effective === "name" && !sorted) sortByDisplayName(results);
    // Browsing everything: kept, so the next visit (or another sort back) is quick.
    if (everything && !matched.partial) this.browse.set(hide, { results: results.slice(), facets, hidden, hiddenList });
    sortResults(results, effective === "name" ? "relevance" : effective);
    return { results, facets, matches, hidden, ...(matched.partial ? { partial: true } : {}) };
  }

  /** Backwards-compatible single-value filtering used by simple callers. */
  search(query: string, filters: { type?: string; product?: string; app?: string } = {}): Entity[] {
    const f: Filters = {};
    for (const [k, v] of Object.entries(filters)) if (v) f[k as Facet] = [v];
    return this.query(query, f).results;
  }
}

// --- why it matched -----------------------------------------------------------------------

/** Property values with the key that holds them ("tenantId", "servers"), for match snippets. */
export function propertyPairs(props: unknown, key = "", out: [string, string][] = [], depth = 0): [string, string][] {
  if (out.length >= MAX_VALUES || depth > 5 || props === null || props === undefined) return out;
  if (typeof props === "string") {
    if (props.length >= 2 && props.length <= 200 && !DATE.test(props)) out.push([key, props]);
  } else if (Array.isArray(props)) {
    for (const v of props) propertyPairs(v, key, out, depth + 1);
  } else if (typeof props === "object") {
    for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
      if (!VALUE_SKIP.has(k)) propertyPairs(v, k, out, depth + 1);
    }
  }
  return out;
}

const FIELD_WORDS: Record<string, string> = {
  name: "name", displayName: "name", description: "description", app: "app", owner: "owner",
  tags: "tags, classifications or terms", body: "search text", values: "a property value", columns: "field",
};

export interface Snippet {
  /** Where it matched, in words. */
  where: string;
  /** The text around the match (a value, or part of the SPL); undefined for name/description. */
  text?: string;
  key?: string;
}

const lower = (s: string) => s.toLowerCase();

/** A short explanation of the match for a result row. */
export function matchSnippet(e: Entity, m: Match | undefined): Snippet | undefined {
  if (!m || !m.fields.length) return undefined;
  const fields = [...new Set(m.fields.map((f) => FIELD_WORDS[f] ?? f))];
  const terms = m.terms.map(lower);
  const has = (t: string) => terms.some((w) => lower(t).includes(w));
  // Name or description matches show in the row already (highlighted).
  if (m.fields.some((f) => f === "name" || f === "displayName" || f === "description")) return { where: fields.join(", ") };
  if (m.fields.includes("columns")) {
    const hit = columnsOf(e).filter((c) => has(c));
    if (hit.length) return { where: hit.length > 1 ? "fields" : "field", text: hit.slice(0, 5).join(", ") };
  }
  if (m.fields.includes("values")) {
    const pair = propertyPairs(searchableProperties(e)).find(([, v]) => has(v));
    if (pair) return { where: fields.join(", "), key: pair[0], text: pair[1] };
  }
  if (m.fields.includes("body")) {
    const p = (e.properties ?? {}) as Record<string, unknown>;
    const text = [p.search, p.definition, p.expression, ...drilldownSpl(p), ...drilldownNames(p), p.nextSteps, (p.microsoft as { resourceGraphQuery?: unknown } | undefined)?.resourceGraphQuery].find((v): v is string => typeof v === "string" && has(v));
    if (text) {
      const at = Math.min(...terms.map((w) => lower(text).indexOf(w)).filter((i) => i >= 0));
      const start = Math.max(0, at - 40);
      return { where: fields.join(", "), text: `${start ? "…" : ""}${text.slice(start, at + 60)}${at + 60 < text.length ? "…" : ""}` };
    }
  }
  return { where: fields.join(", ") };
}

/** Text split into [plain, matched] pieces for highlighting; matching is case-insensitive. */
export function highlightParts(text: string, terms: string[]): [string, boolean][] {
  const words = terms.map(lower).filter((w) => w.length > 1).sort((a, b) => b.length - a.length);
  if (!words.length || !text) return [[text, false]];
  const escaped = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const re = new RegExp(`(${escaped.join("|")})`, "gi");
  return text.split(re).filter((x) => x !== "").map((x) => [x, words.includes(lower(x))] as [string, boolean]);
}

/** Whether the word index is complete; re-renders once when it becomes so. */
export function useSearchReady(search: EntitySearch | undefined): boolean {
  const [ready, setReady] = useState(() => !search || search.ready);
  useEffect(() => {
    if (!search || search.ready) {
      setReady(true);
      return;
    }
    setReady(false);
    let live = true;
    void search.whenReady().then(() => live && setReady(true));
    return () => {
      live = false;
    };
  }, [search]);
  return ready;
}

export { sortSteps };
