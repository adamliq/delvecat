/**
 * What would let a detection that cannot fire work again: enable it, define what it
 * refers to, or bring in the data its data models expect (with the CIM tags that
 * route events into them, and any sourcetypes already in the catalog that carry them).
 */
import type { Entity } from "../generated/catalog";
import { checkTitle } from "./findings";
import type { Catalog } from "./catalog";
import type { DetectionStatus } from "./coverage";

/** CIM data models and the tags their root datasets select (CIM 5.x). */
export const CIM_TAGS: Record<string, string[]> = {
  Alerts: ["alert"],
  Authentication: ["authentication"],
  Certificates: ["certificate"],
  Change: ["change"],
  Data_Access: ["data", "access"],
  DLP: ["dlp", "incident"],
  Email: ["email"],
  Endpoint: ["process", "report", "service", "endpoint", "filesystem", "registry"],
  Intrusion_Detection: ["ids", "attack"],
  Inventory: ["inventory"],
  Malware: ["malware", "attack"],
  Network_Resolution: ["network", "resolution", "dns"],
  Network_Sessions: ["network", "session"],
  Network_Traffic: ["network", "communicate"],
  Performance: ["performance"],
  Updates: ["update", "status"],
  Vulnerabilities: ["vulnerability", "report"],
  Web: ["web"],
};

const KIND_WORDS: Record<string, string> = {
  macro: "Define the macro", lookup: "Create the lookup", index: "Create the index", savedSearch: "Create the saved search",
  eventtype: "Create the event type", dataModel: "Install the data model", tag: "Add the tag",
};

/** Per catalog: "instance|tag" -> sourcetypes carrying the tag (directly or through a tagged
 * event type), built once from the few tag objects. */
const tagged = new WeakMap<Catalog, Map<string, Set<string>>>();

/** Sourcetypes in the catalog that look like they carry a tag (tag objects or eventtypes tagged so). */
function sourcetypesWithTag(catalog: Catalog, instance: string, tag: string): string[] {
  let idx = tagged.get(catalog);
  if (!idx) {
    idx = new Map();
    for (const t of catalog.ofType("tag")) {
      const out = new Set<string>();
      const take = (other: Entity | undefined) => {
        if (other?.type === "sourcetype") out.add(other.name);
        if (other?.type === "eventtype") catalog.eachLink(other.id, true, (_x, st) => { if (st?.type === "sourcetype") out.add(st.name); });
      };
      catalog.eachLink(t.id, true, (_x, o) => take(o));
      // Incoming by type: a tag's incoming links are few, but never walk a hub's.
      for (const ty of ["uses", "mapsTo", "reads"]) catalog.eachEdgeOfType(t.id, false, ty, (_x, o) => take(o));
      const k = `${t.instance}|${t.name}`;
      const have = idx.get(k);
      if (have) out.forEach((n) => have.add(n)); else idx.set(k, out);
    }
    tagged.set(catalog, idx);
  }
  return [...(idx.get(`${instance}|${tag}`) ?? [])].sort();
}

/** Per catalog: each stack's risk rules (risk-only searches), found once. */
const riskRules = new WeakMap<Catalog, Map<string, Entity[]>>();
function riskRulesOn(catalog: Catalog, instance: string): Entity[] {
  let m = riskRules.get(catalog);
  if (!m) {
    m = new Map();
    for (const x of [...catalog.ofType("savedSearch"), ...catalog.ofType("correlationSearch")]) {
      if ((x.properties as { rbaRole?: string } | undefined)?.rbaRole !== "riskOnly") continue;
      const l = m.get(x.instance);
      if (l) l.push(x); else m.set(x.instance, [x]);
    }
    riskRules.set(catalog, m);
  }
  return m.get(instance) ?? [];
}

export function howToFix(catalog: Catalog, d: DetectionStatus): string[] {
  const e: Entity = d.entity;
  const states = d.blockers?.length ? [...new Set(d.blockers.map((b) => b.state))] : [d.state];
  const out: string[] = [];
  if (d.state === "conflict") {
    out.push(`It ${d.fired ? `fired ${d.fired.toLocaleString()} times` : ""}${d.fired && d.riskEvents ? " and " : ""}${d.riskEvents ? `made ${d.riskEvents.toLocaleString()} risk events` : ""} in the usage window, so the checks below may be out of date or wrong: confirm before acting.`);
  }
  for (const st of states) out.push(...adviceFor(catalog, d, e, st));
  return [...new Set(out)];
}

function adviceFor(catalog: Catalog, d: DetectionStatus, e: Entity, state: DetectionStatus["state"]): string[] {
  if (state === "disabled") return [`Enable it in Splunk${e.app ? ` (app ${e.app})` : ""}, if it is still wanted.`];
  if (state === "muted") {
    return d.mutedBy.filter((m) => m.whole).map((m) => `Its findings are suppressed by ${m.entity.name}${m.end ? ` until ${m.end.slice(0, 10)}` : " with no end"}: end the suppression, or narrow it to the noise it was meant for.`);
  }
  if (state === "broken") {
    return (e.lineage?.unresolved ?? []).map((ref) => {
      const [kind, ...rest] = ref.split(":");
      const name = rest.join(":");
      const tags = kind === "dataModel" ? CIM_TAGS[name] : undefined;
      const base = `${KIND_WORDS[kind] ?? `Create the ${kind}`} ${name}, or share it with the detection's app${e.app ? ` (${e.app})` : ""}`;
      return tags ? `${base}: it is part of the Splunk Common Information Model add-on (Splunk_SA_CIM); its events carry the tags ${tags.join(", ")}.` : `${base}.`;
    });
  }
  if (state === "failing") {
    return (d.reasons ?? d.blockers.filter((b) => b.state === "failing").map((b) => ({ check: "", message: b.message })))
      .map((x) => `${x.check ? `${checkTitle(x.check)}: ` : ""}${x.message}. See How to fix on the Health page.`);
  }
  if (state === "noData") {
    // An incident rule reads risk events, not raw data: it needs its risk rules running.
    if ((e.properties as { rbaRole?: string } | undefined)?.rbaRole === "incidentRule") {
      const rules = riskRulesOn(catalog, e.instance);
      const live = rules.filter((x) => !x.disabled);
      return [`It reads risk events, and the risk index has none: check its risk rules are enabled and making risk events${rules.length ? ` (${live.length} of ${rules.length} risk rules on this stack are enabled: ${live.slice(0, 5).map((x) => x.displayName ?? x.name).join(", ")}${live.length > 5 ? "…" : ""})` : " (no risk rules on this stack)"}.`];
    }
    if (!d.dataModels.length) return ["Nothing upstream has events: check the indexes and sourcetypes it searches are receiving data (Lineage tab)."];
    return d.dataModels.map((m) => {
      const tags = CIM_TAGS[m];
      if (!tags) return `Bring in data that feeds the ${m} data model.`;
      const have = [...new Set(tags.flatMap((t) => sourcetypesWithTag(catalog, e.instance, t)))];
      return `Bring in data for the ${m} data model: events tagged ${tags.join(" and ")} (usually from a CIM-compliant add-on).` +
        (have.length ? ` Sourcetypes here already tagged so: ${have.join(", ")}; check they receive events.` : "");
    });
  }
  return [];
}
