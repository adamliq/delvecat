/**
 * Splunk Machine Learning Toolkit models (type mltkModel): who trains a model (searches
 * whose SPL fits it, `fit ... into <model>`: writes), who applies it (`apply <model>`:
 * reads) and who shows its summary (`summary <model>`: uses). See
 * ingestion/src/delvecat_ingest/mltk.py.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { inOrder } from "./order";

export const MLTK_TYPE = "mltkModel";

export interface ModelUse {
  trainedBy: Entity[];
  appliedBy: Entity[];
  summarizedBy: Entity[];
}

/** Where the catalog learned of the model, in words. */
export const MODEL_SOURCES: Record<string, string> = {
  lookupFile: "Model lookup file (__mlspl_<model>.mlmodel)",
  mltkRest: "MLTK's REST endpoint for models",
  trainingSearch: "A search that trains it (no model file yet)",
};

const byName = (a: Entity, b: Entity) => inOrder(a.displayName ?? a.name, b.displayName ?? b.name);

/** The searches, dashboards and panels that train, apply and summarize a model. */
export function modelUse(catalog: Catalog, model: Entity): ModelUse {
  const of = (type: string) => {
    const list: Entity[] = [];
    catalog.eachEdgeOfType(model.id, false, type, (_e, o) => { if (o && !list.some((x) => x.id === o.id)) list.push(o); });
    return list.sort(byName);
  };
  return { trainedBy: of("writes"), appliedBy: of("reads"), summarizedBy: of("uses") };
}

/** The models a search trains and applies (for a search's own page). */
export function modelsOf(catalog: Catalog, search: Entity): { trains: Entity[]; applies: Entity[] } {
  const of = (type: string) => {
    const list: Entity[] = [];
    catalog.eachEdgeOfType(search.id, true, type, (_e, o) => { if (o?.type === MLTK_TYPE) list.push(o); });
    return list.sort(byName);
  };
  return { trains: of("writes"), applies: of("reads") };
}
