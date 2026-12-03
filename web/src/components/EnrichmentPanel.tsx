import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { compile, enrichmentKey, howLabel, isEnrichable, resolveEntity, VALUE_FIELDS, VALUE_LABEL, type EnrichmentInput } from "../lib/enrichment";
import { entityPath } from "../lib/routes";
import { useEnrichment } from "../lib/useEnrichment";
import { EnrichmentForm, useSuggestions } from "./EnrichmentForm";

/** Vendor, product, system ID and owner of an input, sourcetype, source or host, and where
 * each comes from; publishers change them here. */
export function EnrichmentPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  const en = useEnrichment();
  const [editing, setEditing] = useState(false);
  const suggestions = useSuggestions(en.entries);
  const rules = useMemo(() => compile(en.entries), [en.entries]);
  const values = useMemo(() => resolveEntity(catalog, entity, rules), [catalog, entity, rules]);
  if (!isEnrichable(entity.type)) return null;
  // This object's own entry: for this stack, by its exact name.
  const ownKey = enrichmentKey(entity.type, entity.instance, entity.name);
  const own = en.entries.find((e) => e._key === ownKey);
  const initial: EnrichmentInput = own ?? { type: entity.type, instance: entity.instance, pattern: entity.name };
  const nameOf = (id: string) => catalog.byId.get(id)?.name ?? id;
  const any = VALUE_FIELDS.some((f) => values[f]);
  return (
    <section className="enrich-panel" aria-labelledby="enrich-h">
      <div className="results-bar">
        <h2 id="enrich-h">System and vendor</h2>
        {en.canWrite && !editing && (
          <button type="button" className="btn btn-small" onClick={() => setEditing(true)}>{own ? "Change" : "Enter values"}</button>
        )}
      </div>
      {en.error && <p className="error" role="alert">{en.error}</p>}
      {editing ? (
        <EnrichmentForm fixed initial={initial} stacks={[]} suggestions={suggestions} onCancel={() => setEditing(false)}
          onSave={async (e) => { await en.save(e); setEditing(false); }} />
      ) : !en.loaded ? (
        <p className="muted" role="status">Loading…</p>
      ) : any ? (
        <dl className="facts">
          {VALUE_FIELDS.map((f) => {
            const v = values[f];
            return (
              <div key={f} className="fact-pair">
                <dt>{VALUE_LABEL[f]}</dt>
                <dd>
                  {v ? (
                    <>
                      {v.value}{" "}
                      <span className="muted small">
                        · {v.how === "inherited" && v.via ? <>from sourcetype <Link to={entityPath(v.via)}>{nameOf(v.via)}</Link></> : howLabel(v)}
                      </span>
                    </>
                  ) : <span className="muted">not entered</span>}
                </dd>
              </div>
            );
          })}
        </dl>
      ) : (
        <p className="muted">None entered{en.canWrite ? "." : ": catalog publishers enter them."} <Link to="/systems">Systems and vendors</Link></p>
      )}
      {!editing && own && (
        <p className="muted small">
          Entered{own.by ? ` by ${own.by}` : ""}{own.at ? ` on ${new Date(own.at).toLocaleDateString()}` : ""}{own.note ? `: ${own.note}` : ""}.{" "}
          {en.canWrite && <button type="button" className="link-btn" onClick={() => void en.remove(own._key)}>Remove this object's entry</button>}
        </p>
      )}
      <p className="muted small">Kept {en.where}; they apply at once, without a new build.</p>
    </section>
  );
}
