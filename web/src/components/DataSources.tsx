import { Link } from "react-router-dom";
import type { Entity, EntityType } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { typeLabel } from "../lib/labels";
import { upstreamSteps } from "../lib/lineage";
import { useSliced } from "../lib/sliced";
import { entityPath } from "../lib/routes";
import { inOrder } from "../lib/order";

const GROUPS: { title: string; types: EntityType[]; hint: string; direct?: boolean }[] = [
  { title: "Sourcetypes", types: ["sourcetype"], hint: "Sourcetypes whose events are stored in this index", direct: true },
  { title: "Hosts", types: ["host"], hint: "Hosts whose events are stored in this index", direct: true },
  { title: "Forwarders and machines", types: ["forwarder", "deploymentClient", "streamForwarder"],
    hint: "Machines whose data carries a host value sent to this data" },
  { title: "Databases", types: ["externalTable", "dbConnection", "dbInput"], hint: "DB Connect inputs and the tables they read" },
  { title: "Network streams", types: ["streamDefinition", "streamGroup"], hint: "Splunk Stream protocols captured into this data" },
  { title: "Deployment", types: ["serverClass", "deploymentApp"], hint: "Deployment Server classes and apps that configure the inputs" },
  { title: "Inputs", types: ["input"], hint: "Monitor, network, scripted, HEC and modular (add-on) inputs" },
  { title: "Syslog files (rsyslog)", types: ["rsyslogDestination"], hint: "Files an rsyslog server writes that the inputs listed here read" },
];

/** "Where does this data come from?" for indexes and sourcetypes. */
export function DataSources({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  // From an index of a large catalog this walks tens of thousands of hosts: a slice at a time.
  const up = useSliced(() => upstreamSteps(catalog, entity.id, 8), [catalog, entity.id]);
  if (!up) return <p className="muted small" role="status">Finding where this data comes from…</p>;
  // What sends straight here. Inputs are only those that send here themselves (or name it in
  // their settings): reached through a host or a sourcetype, an input may well send elsewhere.
  const direct = new Set<string>();
  catalog.eachEdgeOfType(entity.id, false, "feeds", (e) => { direct.add(e.from); });
  const key = entity.type === "index" ? "index" : "sourcetype";
  const named = (e: Entity) => (e.properties as Record<string, unknown> | undefined)?.[key] === entity.name;
  const sends = (e: Entity) => e.type !== "input" || direct.has(e.id) || named(e);
  // An rsyslog file counts only through an input that sends here.
  const readBySender = (e: Entity) => {
    let yes = false;
    catalog.eachEdgeOfType(e.id, true, "feeds", (_x, o) => { if (o?.type === "input" && sends(o)) yes = true; });
    return yes;
  };
  const groups = GROUPS.filter((g) => !g.direct || entity.type === "index").map((g) => ({
    ...g,
    items: (g.direct ? [...direct].map((id) => catalog.byId.get(id)!).filter((e) => e && g.types.includes(e.type))
      : up.filter((e) => g.types.includes(e.type) && sends(e) && (e.type !== "rsyslogDestination" || readBySender(e))))
      .sort((a, b) => inOrder(a.name, b.name)),
  })).filter((g) => g.items.length);
  // On an index: which sourcetypes inputs declare for it and which were seen in it.
  const declared = new Map<string, Entity>();
  const seen = new Set<string>();
  let measured = false;
  if (entity.type === "index") {
    for (const i of catalog.ofType("input")) {
      const p = (i.properties ?? {}) as Record<string, unknown>;
      if (p.index === entity.name && typeof p.sourcetype === "string" && !i.disabled) {
        const st = catalog.findOne(entity.instance, "sourcetype", p.sourcetype) ?? catalog.ofType("sourcetype").find((x) => x.name === p.sourcetype);
        if (st) declared.set(st.name, st);
      }
    }
    for (const st of catalog.ofType("sourcetype")) {
      if (st.instance !== entity.instance) continue;
      const by = (((st.properties ?? {}) as { observed?: { eventsByIndex?: Record<string, number> } }).observed ?? {}).eventsByIndex;
      if (by) measured = true;
      if (by && Number(by[entity.name] ?? 0) > 0) seen.add(st.name);
    }
    const sts = groups.find((g) => g.title === "Sourcetypes");
    const missing = [...declared.values()].filter((st) => !sts?.items.some((x) => x.name === st.name));
    if (missing.length) {
      if (sts) sts.items = [...sts.items, ...missing].sort((a, b) => inOrder(a.name, b.name));
      else groups.unshift({ ...GROUPS[0], items: missing });
    }
  }
  const stNote = (e: Entity) => {
    if (entity.type !== "index" || e.type !== "sourcetype" || !measured) return null;
    const d = declared.has(e.name), o = seen.has(e.name);
    // "Seen but not declared" only where inputs for this index are known at all.
    if ((d && o) || (!d && !declared.size)) return null;
    return <span className="muted small"> {d ? "(an input declares it; no events seen)" : o ? "(seen; no input here declares it)" : ""}</span>;
  };
  if (!groups.length) return null;
  return (
    <section>
      <h2>Where this data comes from</h2>
      <div className="rel-grid">
        {groups.map((g) => (
          <div key={g.title} className="rel-group">
            <h3 title={g.hint}>{g.title} <span className="muted">({g.items.length})</span></h3>
            <ul className="plain-list">
              {g.items.slice(0, 15).map((e) => (
                <li key={e.id}>
                  {g.types.length > 1 && <><span className="muted rel-type">{typeLabel(e.type)}</span>{" "}</>}
                  <Link to={`${entityPath(e.id)}?tab=lineage`}>{e.displayName ?? e.name}</Link>
                  {e.disabled && <span className="muted small"> (disabled)</span>}
                  {stNote(e)}
                  {e.type === "input" && entity.type === "index" && !named(e) && direct.has(e.id) && (
                    <span className="muted small"> (sets no index: the default index)</span>
                  )}
                </li>
              ))}
              {g.items.length > 15 && <li className="muted small">…and {g.items.length - 15} more</li>}
            </ul>
          </div>
        ))}
      </div>
    </section>
  );
}
