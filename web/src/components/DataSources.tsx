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
];

/** "Where does this data come from?" for indexes and sourcetypes. */
export function DataSources({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  // From an index of a large catalog this walks tens of thousands of hosts: a slice at a time.
  const up = useSliced(() => upstreamSteps(catalog, entity.id, 8), [catalog, entity.id]);
  if (!up) return <p className="muted small" role="status">Finding where this data comes from…</p>;
  // What sends straight here. Inputs are only those that send here themselves (or name it in
  // their settings): reached through a host or a sourcetype, an input may well send elsewhere.
  const direct = new Set(catalog.edgesTo(entity.id).filter((e) => e.type === "feeds").map((e) => e.from));
  const key = entity.type === "index" ? "index" : "sourcetype";
  const named = (e: Entity) => (e.properties as Record<string, unknown> | undefined)?.[key] === entity.name;
  const groups = GROUPS.filter((g) => !g.direct || entity.type === "index").map((g) => ({
    ...g,
    items: (g.direct ? [...direct].map((id) => catalog.byId.get(id)!).filter((e) => e && g.types.includes(e.type))
      : up.filter((e) => g.types.includes(e.type) && (e.type !== "input" || direct.has(e.id) || named(e))))
      .sort((a, b) => inOrder(a.name, b.name)),
  })).filter((g) => g.items.length);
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
