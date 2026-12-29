import { useMemo } from "react";
import { useCatalog } from "../lib/CatalogContext";
import { useDataFlow } from "../lib/useDataFlow";
import { MEASURES } from "../lib/dataSize";
import { DataSizeView } from "../components/DataSizeView";
import { flag, useUrlState } from "../lib/urlState";
import { oneOf } from "../lib/params";
import { SHOWBACK_BY, showback, type ShowbackBy } from "../lib/showback";
import { ShowbackTable } from "../components/Showback";
import { SearchCostView } from "../components/SearchCost";
import { COST_BY, costBy, type CostBy } from "../lib/searchCost";
import { onTabKeys } from "../lib/tabKeys";
import "./DataSizePage.css";

const GROUP_IDS = SHOWBACK_BY.map((b) => b.id);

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
  const flows = model?.indexes ?? [];
  // An unknown measure (?by=foo) is the default one.
  const measure = oneOf(params.get("by"), MEASURE_IDS, "disk");
  // Showback: totals by domain, owner team or data product instead of the map (?group=).
  const group = params.get("group") && (GROUP_IDS as string[]).includes(params.get("group")!) ? (params.get("group") as ShowbackBy) : undefined;
  const internal = flag(params, "internal");
  const rows = useMemo(() => (group && model ? showback(catalog, model.indexes, group, { internal }) : []), [catalog, model, group, internal]);
  // Search cost (?tab=cost): who pays for reading, by ?charge= (owner team by default).
  const tab = params.get("tab") === "cost" ? "cost" : "size";
  const charge = oneOf(params.get("charge"), COST_BY.map((b) => b.id), "owner") as CostBy;
  // Search time beside the showback, for the groups both have.
  const searchTime = useMemo(() => {
    if (!group) return undefined;
    // A search with no owner team is Unassigned here (the showback has no app rows).
    const m = new Map<string, { secs: number; estimated: boolean }>();
    for (const r of costBy(catalog, group, { appFallback: false })) m.set(r.name, { secs: r.saved, estimated: r.estimated });
    return m;
  }, [catalog, group]);
  const tabs: [string, string][] = [["size", "Size"], ["cost", "Search cost"]];
  return (
    <div className="datasize-page">
      <h1>Data size</h1>
      <p className="lede">How much data each stack, index and sourcetype holds on disk and takes in a day, how full each index is against its size cap, and where data is frozen before its retention; and on Search cost, whose searches spend the search time reading it. From the index settings, counts and audit log the build reads.</p>
      <div className="tabs topo-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {tabs.map(([id, label]) => (
          <button key={id} id={`datasize-tab-${id}`} type="button" role="tab" aria-selected={tab === id} aria-controls="datasize-panel" tabIndex={tab === id ? 0 : -1} className={tab === id ? "tab active" : "tab"} onClick={() => set({ tab: id === "size" ? undefined : id })}>{label}</button>
        ))}
      </div>
      <div id="datasize-panel" role="tabpanel" aria-labelledby={`datasize-tab-${tab}`}>
      {tab === "cost" ? <SearchCostView catalog={catalog} by={charge} setBy={(b) => set({ charge: b === "owner" ? undefined : b })} /> : <>
      <div className="topo-toolbar">
        <label className="sort">
          Group by
          <select value={group ?? ""} onChange={(e) => set({ group: e.target.value || undefined })}>
            <option value="">Stack and index (map)</option>
            {SHOWBACK_BY.map((b) => <option key={b.id} value={b.id}>{b.label} (showback)</option>)}
          </select>
        </label>
      </div>
      {ready && group ? (
        <section aria-label="Showback">
          <p className="small muted">
            License, disk and events by the {SHOWBACK_BY.find((b) => b.id === group)!.label.toLowerCase()} the annotations give each index. An index with none is split among its sourcetypes by their share of its events (≈ marks those estimates);
            what no annotation assigns is “Unassigned”. An index with several {group === "owner" ? "owners" : group === "product" ? "data products" : "domains"} is split evenly among them.
            {internal ? "" : " Internal indexes are left out."}
          </p>
          <ShowbackTable rows={rows} by={group} searchTime={searchTime} />
        </section>
      ) : !ready ? <p className="muted" role="status">Working out sizes for {count.toLocaleString()} indexes…</p> : !flows.length ? <p className="muted">No indexes in this catalog.</p> : (
        <DataSizeView catalog={catalog} flows={flows} focus={params.get("in") ?? undefined} setFocus={(id) => set({ in: id })}
          measure={measure} setMeasure={(m) => set({ by: m === "disk" ? undefined : m })}
          internal={internal} setInternal={(on) => set({ internal: on, in: undefined })} />
      )}
      </>}
      </div>
    </div>
  );
}
