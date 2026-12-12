import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import { useCatalog } from "../lib/CatalogContext";
import { entityPath } from "../lib/routes";
import { datasetOf, keyIndicatorOf, SEARCH_ROLE_NAMES, searchRoles, summaryWriters, swimLanesOf, writtenBy } from "../lib/searchRoles";

const name = (e: Entity) => e.displayName ?? e.name;
const MAX = 12;

function Links({ items }: { items: Entity[] }) {
  return (
    <>
      {items.slice(0, MAX).map((x, i) => (
        <span key={x.id}>{i ? ", " : ""}<Link to={entityPath(x.id)}>{name(x)}</Link></span>
      ))}
      {items.length > MAX && <span className="muted"> and {(items.length - MAX).toLocaleString()} more</span>}
    </>
  );
}

/** A saved search's further roles (table dataset, key indicator, swim lane, lookup or
 * summary index it keeps up to date); on an index, the searches that make it a summary index. */
export function SearchRolesPanel({ entity }: { entity: Entity }) {
  const { catalog } = useCatalog();
  if (entity.type === "index") {
    const writers = summaryWriters(catalog, entity);
    if (!writers.length) return null;
    return (
      <section>
        <h2>Summary index</h2>
        <p>Filled by summary indexing in {writers.length === 1 ? "this search" : `${writers.length.toLocaleString()} searches`}: <Links items={writers} />.</p>
      </section>
    );
  }
  const roles = searchRoles(entity);
  if (!roles.length) return null;
  const ki = keyIndicatorOf(entity);
  const lanes = swimLanesOf(entity);
  const dataset = datasetOf(entity);
  return (
    <section>
      <h2>Search role</h2>
      <dl className="facts">
        {roles.map((r) => (
          <div key={r} className="fact-pair">
            <dt>{SEARCH_ROLE_NAMES[r]}</dt>
            <dd>
              {r === "tableDataset" && <>A table dataset{dataset?.description ? <>: {dataset.description}</> : null}</>}
              {r === "keyIndicator" && ki && (
                <>
                  Shown as <strong>{ki.title ?? name(entity)}</strong>
                  {ki.subtitle ? <> ({ki.subtitle})</> : null} on ES dashboards
                  {ki.threshold ? <> · threshold {ki.threshold}{ki.invert ? " (lower is worse)" : ""}</> : null}
                </>
              )}
              {r === "swimLane" && lanes.map((l, i) => (
                <span key={i}>{i ? "; " : ""}Lane <strong>{l.title ?? name(entity)}</strong> on the {l.investigator === "asset" ? "Asset" : "Identity"} Investigator{l.collection ? ` (collection ${l.collection})` : ""}</span>
              ))}
              {(r === "searchDrivenLookup" || r === "lookupGenerating") && (() => {
                const lookups = writtenBy(catalog, entity, "lookup");
                return lookups.length ? <>Keeps <Links items={lookups} /> up to date</> : <>Writes a lookup (outputlookup)</>;
              })()}
              {r === "summaryIndexing" && (() => {
                const indexes = writtenBy(catalog, entity, "index").filter((x) => summaryWriters(catalog, x).includes(entity));
                return indexes.length ? <>Writes its results to <Links items={indexes} /></> : <>Writes its results to a summary index</>;
              })()}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
