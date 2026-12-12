/**
 * What else a saved search is, beyond a report or alert: knowledge objects Splunk and ES
 * store as saved searches. Table datasets (dataset.type), ES key indicators
 * (action.keyindicator), ES swim lanes (display.page.<asset|identity>_investigator.*),
 * searches that keep a lookup up to date (outputlookup, or the lookup alert action) — in an
 * ES app, a search-driven lookup — and summary indexing (the summary index action, collect
 * or an si- command).
 */
import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";

export type SearchRole = "tableDataset" | "keyIndicator" | "swimLane" | "searchDrivenLookup" | "lookupGenerating" | "summaryIndexing";

export const SEARCH_ROLE_NAMES: Record<SearchRole, string> = {
  tableDataset: "Table dataset",
  keyIndicator: "ES key indicator",
  swimLane: "ES swim lane",
  searchDrivenLookup: "ES search-driven lookup",
  lookupGenerating: "Lookup-generating search",
  summaryIndexing: "Summary indexing",
};

/** Apps that ship or hold ES content: the suite, its domain add-ons and supporting add-ons. */
const ES_APP = /^(SplunkEnterpriseSecuritySuite$|DA-ESS-|SA-)/;
/** Commands that write results to a summary index. */
const SUMMARY_COMMANDS = new Set(["collect", "mcollect", "meventcollect", "sichart", "sirare", "sistats", "sitimechart", "sitop"]);
const SEARCHES = new Set<string>(["savedSearch", "correlationSearch"]);

export interface KeyIndicator { title?: string; subtitle?: string; value?: string; threshold?: string; delta?: string; invert?: boolean; group?: string }
export interface SwimLane { investigator: "asset" | "identity"; title?: string; color?: string; collection?: string; order?: string }

type Props = { dataset?: { type?: string; description?: string }; keyIndicator?: KeyIndicator; swimLanes?: SwimLane[]; actions?: string[] };
const propsOf = (e: Entity) => (e.properties ?? {}) as Props;

export function searchRoles(e: Entity): SearchRole[] {
  if (!SEARCHES.has(e.type)) return [];
  const p = propsOf(e);
  const commands = new Set(e.lineage?.commands ?? []);
  const actions = new Set(p.actions ?? []);
  const out: SearchRole[] = [];
  if (p.dataset?.type) out.push("tableDataset");
  if (p.keyIndicator) out.push("keyIndicator");
  if (p.swimLanes?.length) out.push("swimLane");
  if (commands.has("outputlookup") || actions.has("lookup") || actions.has("populate_lookup")) {
    out.push(e.app && ES_APP.test(e.app) ? "searchDrivenLookup" : "lookupGenerating");
  }
  if (actions.has("summary_index") || [...commands].some((c) => SUMMARY_COMMANDS.has(c))) out.push("summaryIndexing");
  return out;
}

export const keyIndicatorOf = (e: Entity): KeyIndicator | undefined => propsOf(e).keyIndicator;
export const swimLanesOf = (e: Entity): SwimLane[] => propsOf(e).swimLanes ?? [];
export const datasetOf = (e: Entity): { type?: string; description?: string } | undefined => propsOf(e).dataset;

/** What a search writes of a type ("lookup", "index"): the objects its writes links reach. */
export function writtenBy(catalog: Catalog, e: Entity, type: "lookup" | "index"): Entity[] {
  const out: Entity[] = [];
  catalog.eachEdgeOfType(e.id, true, "writes", (_edge, other) => {
    if (other?.type === type && !out.includes(other)) out.push(other);
  });
  return out;
}

/** The searches that fill an index by summary indexing: it is a summary index when any do.
 * (Not ES findings or risk events: those are written by the notable and risk actions.) */
export function summaryWriters(catalog: Catalog, index: Entity): Entity[] {
  if (index.type !== "index") return [];
  const out: Entity[] = [];
  catalog.eachEdgeOfType(index.id, false, "writes", (_edge, other) => {
    if (other && searchRoles(other).includes("summaryIndexing") && !out.includes(other)) out.push(other);
  });
  return out;
}
