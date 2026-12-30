import { Link } from "react-router-dom";
import type { Entity } from "../generated/catalog";
import type { Catalog } from "../lib/catalog";
import { typeLabel } from "../lib/labels";
import { MLTK_TYPE, MODEL_SOURCES, modelUse, modelsOf } from "../lib/mltkModels";
import { entityPath } from "../lib/routes";

const SHOWN = 20;

function Links({ items, none }: { items: Entity[]; none: string }) {
  if (!items.length) return <span className="muted">{none}</span>;
  return (
    <>
      {items.slice(0, SHOWN).map((e, i) => (
        <span key={e.id}>
          {i ? ", " : ""}
          <Link to={entityPath(e.id)}>{e.displayName ?? e.name}</Link>
          {e.type !== "savedSearch" && <span className="muted"> ({typeLabel(e.type).toLowerCase()})</span>}
          {e.disabled && <span className="muted"> (disabled)</span>}
        </span>
      ))}
      {items.length > SHOWN && <span className="muted"> and {(items.length - SHOWN).toLocaleString()} more</span>}
    </>
  );
}

/** An MLTK model: its algorithm, where the catalog found it, and the searches that train,
 * apply and summarize it. */
export function MltkModelPanel({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (entity.type !== MLTK_TYPE) return null;
  const p = (entity.properties ?? {}) as { algorithm?: string; source?: string; modelType?: string };
  // An ONNX model is uploaded, not trained by a search.
  const uploaded = p.modelType === "onnx";
  const use = modelUse(catalog, entity);
  return (
    <section>
      <h2>MLTK model</h2>
      <dl className="facts">
        <div className="fact-pair"><dt>Algorithm</dt><dd>{p.algorithm ?? <span className="muted">not known</span>}</dd></div>
        {p.modelType && <div className="fact-pair"><dt>Kind</dt><dd>{uploaded ? "ONNX (uploaded)" : p.modelType === "mlspl" ? "MLTK (trained with fit)" : p.modelType}</dd></div>}
        {p.source && <div className="fact-pair"><dt>Found from</dt><dd>{MODEL_SOURCES[p.source] ?? p.source}</dd></div>}
        <div className="fact-pair"><dt>Trained by</dt><dd><Links items={use.trainedBy} none={uploaded ? "uploaded, not trained by a search" : "no search trains it (fit ... into)"} /></dd></div>
        <div className="fact-pair"><dt>Applied by</dt><dd><Links items={use.appliedBy} none="no search applies it" /></dd></div>
        {use.summarizedBy.length > 0 && <div className="fact-pair"><dt>Summary shown by</dt><dd><Links items={use.summarizedBy} none="" /></dd></div>}
      </dl>
    </section>
  );
}

/** A search's MLTK models: those it trains and those it applies. */
export function SearchModels({ catalog, entity }: { catalog: Catalog; entity: Entity }) {
  if (entity.type === MLTK_TYPE) return null;
  const { trains, applies } = modelsOf(catalog, entity);
  if (!trains.length && !applies.length) return null;
  return (
    <section>
      <h2>MLTK models</h2>
      <dl className="facts">
        {trains.length > 0 && <div className="fact-pair"><dt>Trains</dt><dd><Links items={trains} none="" /></dd></div>}
        {applies.length > 0 && <div className="fact-pair"><dt>Applies</dt><dd><Links items={applies} none="" /></dd></div>}
      </dl>
    </section>
  );
}
