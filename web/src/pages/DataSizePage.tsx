import { startTransition, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useCatalog } from "../lib/CatalogContext";
import { dataFlow } from "../lib/dataFlow";
import type { Measure } from "../lib/dataSize";
import { DataSizeView } from "../components/DataSizeView";

/** Data size: how much data each stack, index and sourcetype holds and takes in. */
export function DataSizePage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useSearchParams();
  // With many indexes the sizes take a moment: the page shows first, then works them out.
  const count = useMemo(() => catalog.ofType("index").length, [catalog]);
  const [ready, setReady] = useState(count < 3000);
  useEffect(() => {
    if (ready) return;
    const t = setTimeout(() => startTransition(() => setReady(true)), 30);
    return () => clearTimeout(t);
  }, [ready]);
  const flows = useMemo(() => (ready ? dataFlow(catalog).indexes : []), [catalog, ready]);
  const set = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    setParams(next, { replace: true });
  };
  return (
    <div className="datasize-page">
      <h1>Data size</h1>
      <p className="muted small">How much data each stack, index and sourcetype holds on disk and takes in a day, how full each index is against its size cap, and where data is frozen before its retention. From the index settings and counts the build reads; nothing new is collected.</p>
      {!ready ? <p className="muted" role="status">Working out sizes for {count.toLocaleString()} indexes…</p> : !flows.length ? <p className="muted">No indexes in this catalog.</p> : (
        <DataSizeView catalog={catalog} flows={flows} focus={params.get("in") ?? undefined} setFocus={(id) => set({ in: id })}
          measure={(params.get("by") as Measure | null) ?? "disk"} setMeasure={(m) => set({ by: m === "disk" ? undefined : m })}
          internal={params.get("internal") === "1"} setInternal={(on) => set({ internal: on ? "1" : undefined, in: undefined })} />
      )}
    </div>
  );
}
