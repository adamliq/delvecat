import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { entityPath } from "../lib/routes";
import { dataModelFields, modelFeeders } from "../lib/schema";
import { LazyDetails } from "./LazyDetails";

/** The sourcetypes a data model reads (directly or through CIM tags) and, for each, the
 * model's fields its events lack: what an onboarding still has to extract or alias. */
export function DataModelFeeders({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const feeders = useMemo(() => (entity.type === "dataModel" ? modelFeeders(catalog, entity) : []), [catalog, entity]);
  if (entity.type !== "dataModel") return null;
  const { fromReference } = dataModelFields(entity);
  return (
    <section>
      <h2>Fed by</h2>
      {!feeders.length ? (
        <p className="muted">No sourcetype in the catalog maps to this data model (no tag or event type on one is used by it).
          Searches over it return nothing until a sourcetype is tagged for it.</p>
      ) : (
        <>
          <p className="small muted">
            Sourcetypes whose tags or event types this model uses, with the model&apos;s fields their events lack
            {fromReference ? " (fields from the CIM reference: the model lists too few of its own)" : ""}.
            A missing field is empty in the model for that sourcetype: extract it or add a field alias.
          </p>
          <ul className="plain-list">
            {feeders.map((f) => (
              <li key={f.sourcetype.id}>
                <Link to={entityPath(f.sourcetype.id)}>{f.sourcetype.name}</Link>{" "}
                {!f.sampled ? <span className="muted small">· no fields sampled yet</span>
                  : !f.missing.length ? <span className="small">· has every field</span>
                  : (
                    <LazyDetails summary={<span className="small">· lacks {f.missing.length} field{f.missing.length === 1 ? "" : "s"}</span>}>
                      {() => <p className="small">{f.missing.map((n, i) => <span key={n}>{i > 0 && ", "}<code>{n}</code></span>)}</p>}
                    </LazyDetails>
                  )}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
