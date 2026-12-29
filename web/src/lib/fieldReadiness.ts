/**
 * Field readiness of a detection: for each field its search uses, whether the sourcetypes
 * that feed it have that field. A detection can look ready (data flows, nothing broken) and
 * still find nothing when a field it filters or groups on is never extracted from its data.
 *
 * Provided: the sourcetype has the field (sampled from events, or defined in props.conf).
 * Lacking: fields were sampled from the sourcetype's events and this one was not among them.
 * Unknown: nothing was sampled, so the catalog cannot tell.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { fieldName } from "./fieldLineage";
import { modelFeeders, schemaFields } from "./schema";
import { inOrder } from "./order";

export type FieldState = "provided" | "lacking" | "unknown";

/** Fields every event has, whatever its sourcetype: never lacking. */
const DEFAULT_FIELDS = new Set([
  "_time", "_raw", "_indextime", "_cd", "_serial", "_si", "_sourcetype", "host", "source", "sourcetype", "index",
  "splunk_server", "splunk_server_group", "linecount", "punct", "eventtype", "tag", "timestartpos", "timeendpos",
]);
const isDefault = (n: string) => DEFAULT_FIELDS.has(n) || n.startsWith("date_") || n.startsWith("tag::");

export interface FieldNeed {
  /** The field as the search names it (a data model's with its dataset, Authentication.user). */
  name: string;
  /** The name looked for on the sourcetypes. */
  field: string;
  how: string[];
  bySourcetype: { sourcetype: Entity; state: FieldState }[];
}

export interface FieldReadiness {
  source: string;
  sourcetypes: Entity[];
  fields: FieldNeed[];
  /** Fields some sampled feeding sourcetype lacks. */
  lacking: number;
}

type Used = { name: string; how?: string[] };

/** The sourcetypes whose events a search reads: those it names (sourcetype=), else those
 * feeding the indexes it reads (as the build links fields to searches); for a data model
 * search, the sourcetypes the model is fed by. */
function feedingSourcetypes(catalog: Catalog, e: Entity, source: string): Entity[] {
  const out = new Map<string, Entity>();
  if (source === "datamodel") {
    catalog.eachEdgeOfType(e.id, true, "reads", (_x, dm) => {
      if (dm?.type === "dataModel") for (const f of modelFeeders(catalog, dm)) out.set(f.sourcetype.id, f.sourcetype);
    });
    return [...out.values()];
  }
  catalog.eachEdgeOfType(e.id, true, "reads", (_x, o) => { if (o?.type === "sourcetype") out.set(o.id, o); });
  if (out.size) return [...out.values()];
  catalog.eachEdgeOfType(e.id, true, "reads", (_x, ix) => {
    if (ix?.type !== "index") return;
    catalog.eachEdgeOfType(ix.id, false, "feeds", (_y, st) => { if (st?.type === "sourcetype") out.set(st.id, st); });
  });
  return [...out.values()];
}

const sampled = (catalog: Catalog, st: Entity) =>
  schemaFields(catalog, st).some((f) => (f.properties as { observed?: unknown } | undefined)?.observed !== undefined);

/** The detection's fields against its feeding sourcetypes; undefined when its search's
 * fields were not worked out, or it reads neither events nor a data model. */
export function fieldReadiness(catalog: Catalog, e: Entity): FieldReadiness | undefined {
  const fl = e.lineage?.fields as { source?: string; used?: Used[] } | undefined;
  if (!fl?.used?.length || (fl.source !== "events" && fl.source !== "datamodel")) return undefined;
  const source = fl.source;
  const sourcetypes = feedingSourcetypes(catalog, e, source).sort((a, b) => inOrder(a.name, b.name));
  const have = new Map(sourcetypes.map((st) => [st.id, new Set(schemaFields(catalog, st).map(fieldName))]));
  const wasSampled = new Map(sourcetypes.map((st) => [st.id, sampled(catalog, st)]));
  const fields: FieldNeed[] = [];
  const seen = new Set<string>();
  for (const u of fl.used) {
    // A data model field is named with its dataset: the sourcetype carries the bare name.
    const field = source === "datamodel" && u.name.includes(".") ? u.name.slice(u.name.lastIndexOf(".") + 1) : u.name;
    if (isDefault(field) || seen.has(u.name)) continue;
    seen.add(u.name);
    fields.push({
      name: u.name, field, how: u.how ?? [],
      bySourcetype: sourcetypes.map((st) => ({
        sourcetype: st,
        state: have.get(st.id)!.has(field) ? "provided" : wasSampled.get(st.id) ? "lacking" : "unknown",
      })),
    });
  }
  const lacking = fields.filter((f) => f.bySourcetype.some((b) => b.state === "lacking")).length;
  return { source, sourcetypes, fields, lacking };
}
