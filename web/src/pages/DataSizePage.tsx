import { useMemo } from "react";
import { useCatalog } from "../lib/CatalogContext";
import { useDataFlow, useDataFlowProgress } from "../lib/useDataFlow";
import { Progress } from "../components/Progress";
import { MEASURES } from "../lib/dataSize";
import { DataSizeView } from "../components/DataSizeView";
import { flag, useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";

const MEASURE_IDS = MEASURES.map((m) => m.id);

/** Data size: how much data each stack, index and sourcetype holds and takes in. */
export function DataSizePage() {
  const { catalog } = useCatalog();
  const [params, set] = useUrlState();
  // On a large catalog the sizes take a moment: the page shows first, then works them out
  // a slice at a time (per catalog, so a change of scope to a large one waits too).
  const count = useMemo(() => catalog.ofType("index").length, [catalog]);
  const model = useDataFlow(catalog);
  const ready = !!model;
  const share = useDataFlowProgress(catalog, !ready);
  const flows = model?.indexes ?? [];
  // An unknown measure (?by=foo) is the default one.
  const measure = oneOf(params.get("by"), MEASURE_IDS, "disk");
  return (
    <div className="datasize-page">
      <h1>Data size</h1>
      <p className="muted small">How much data each stack, index and sourcetype holds on disk and takes in a day, how full each index is against its size cap, and where data is frozen before its retention. From the index settings and counts the build reads; nothing new is collected.</p>
      {!ready ? <Progress share={share} label="Working out sizes" stage={`working out sizes for ${count.toLocaleString()} indexes…`} /> : !flows.length ? <p className="muted">No indexes in this catalog.</p> : (
        <DataSizeView catalog={catalog} flows={flows} focus={params.get("in") ?? undefined} setFocus={(id) => set({ in: id })}
          measure={measure} setMeasure={(m) => set({ by: m === "disk" ? undefined : m })}
          internal={flag(params, "internal")} setInternal={(on) => set({ internal: on, in: undefined })} />
      )}
    </div>
  );
}
