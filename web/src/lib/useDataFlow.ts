import { useEffect, useState } from "react";
import type { Catalog } from "./catalog";
import { dataFlow, dataFlowInSlices, dataFlowReady, type DataFlowModel } from "./dataFlow";

/** Catalogs smaller than this work out their data flow at once (well under a second). */
const AT_ONCE = 50_000;

/** The data flow of a catalog for a page: at once for small catalogs; for large ones
 * undefined at first, while it is worked out in slices (the page responding), then the
 * model. */
export function useDataFlow(catalog: Catalog): DataFlowModel | undefined {
  const [, setDone] = useState(0);
  const model = dataFlowReady(catalog) ?? (catalog.entities.length < AT_ONCE ? dataFlow(catalog) : undefined);
  useEffect(() => {
    if (model) return;
    let live = true;
    void dataFlowInSlices(catalog).then(() => live && setDone((n) => n + 1));
    return () => { live = false; };
  }, [catalog, model]);
  return model;
}
