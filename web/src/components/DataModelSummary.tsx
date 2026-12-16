import type { Entity } from "../generated/catalog";
import { datasetPath, datasetsOf } from "../lib/dataModels";

/** A data model's datasets in a few numbers, on its Overview (the Datasets tab has them
 * in full: listing every one here built a page of hundreds of thousands of elements). */
export function DataModelSummary({ entity, onOpen }: { entity: Entity; onOpen: () => void }) {
  const datasets = datasetsOf(entity);
  if (!datasets.length) return null;
  const names = new Set(datasets.map((d) => d.name));
  const top = datasets.filter((d) => !d.parent || !names.has(d.parent)).length;
  const deepest = Math.max(...datasets.map((d) => datasetPath(d).split(".").length));
  const own = datasets.reduce((n, d) => n + (d.fieldInfo?.length ?? 0), 0);
  const calcs = datasets.reduce((n, d) => n + (d.calculations?.length ?? 0), 0);
  return (
    <section>
      <h2>Datasets</h2>
      <dl className="facts">
        <div className="fact-pair"><dt>Datasets</dt><dd>{datasets.length.toLocaleString()} ({top.toLocaleString()} at the top level{deepest > 1 && `, up to ${deepest} levels deep`})</dd></div>
        <div className="fact-pair"><dt>Fields defined</dt><dd>{own.toLocaleString()}{calcs > 0 && ` · ${calcs.toLocaleString()} calculation${calcs === 1 ? "" : "s"}`}</dd></div>
        <div className="fact-pair"><dt>Accelerated</dt><dd>{entity.properties?.accelerated ? `Yes${typeof entity.properties?.accelerationEarliest === "string" ? `, summaries from ${entity.properties.accelerationEarliest}` : ""}` : "No"}</dd></div>
      </dl>
      <button type="button" className="link-btn" onClick={onOpen}>See each dataset on the Datasets tab</button>
    </section>
  );
}
