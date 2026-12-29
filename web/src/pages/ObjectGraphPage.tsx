import { useMemo, useState } from "react";
import { BloomGraph } from "../components/BloomGraph";
import { CypherPanel } from "../components/CypherPanel";
import { useCatalog } from "../lib/CatalogContext";
import { objectModel } from "../lib/objectGraph";
import { useUrlState } from "../lib/urlState";
import { AccessMatrix } from "../components/AccessMatrix";
import { onTabKeys } from "../lib/tabKeys";
import { useNarrow } from "../components/NavParts";
import "./ObjectGraphPage.css";

const VIEWS: [string, string][] = [["graph", "Graph"], ["access", "Role × index access"]];

/** Every object and relationship, explored one hop at a time from any starting object, or
 * found with a Cypher query and drawn. */
export function ObjectGraphPage() {
  const { catalog } = useCatalog();
  const [params, set] = useUrlState();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  // A query's results drawn instead of a starting object, until another start is picked;
  // kept with the catalog they came from, so a change of scope drops them.
  const [seeded, setSeeded] = useState<{ catalog: typeof catalog; seed: { key: string; ids: string[] } } | undefined>();
  const seed = seeded?.catalog === catalog ? seeded.seed : undefined;
  const setSeed = (next: { key: string; ids: string[] } | undefined) => setSeeded(next && { catalog, seed: next });
  const phone = useNarrow("(max-width: 600px)");
  const cypher = <CypherPanel docked catalog={catalog} query={params.get("q") ?? ""} setQuery={(q) => set({ q })} onShow={(ids, key) => setSeed({ ids, key })} />;
  const view = params.get("view") === "access" ? "access" : "graph";
  return (
    <div className="objectgraph-page">
      <h1>Object graph</h1>
      {/* Folded: the graph and its query bar come first. */}
      <details className="graph-about small muted">
        <summary>About this graph</summary>
        <p>Start from any object and bloom out over every relationship the catalog has, deployment servers included: what an app contains, what a role grants, what a lookup is used by, which classes a deployment server has. Many neighbours of one type come as one bundle to open a few at a time; an object&apos;s panel expands one relationship at a time too. Arrows go the way relationships are stored, as Cypher matches them (or the way data flows, if you choose). Or ask in Cypher above the graph: what it finds is drawn.</p>
      </details>
      {/* Another form for one question: who can search what reads better as a matrix. */}
      <div className="tabs topo-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKeys}>
        {VIEWS.map(([id, label]) => (
          <button key={id} id={`objectgraph-tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls="objectgraph-panel" tabIndex={view === id ? 0 : -1} className={view === id ? "tab active" : "tab"} onClick={() => set({ view: id === "graph" ? undefined : id })}>{label}</button>
        ))}
      </div>
      <div id="objectgraph-panel" role="tabpanel" aria-labelledby={`objectgraph-tab-${view}`}>
      {view === "access" ? (
        <AccessMatrix catalog={catalog} onPick={(id) => { setSeed(undefined); set({ view: undefined, start: id }); }} />
      ) : (
        <>
          {phone && !params.get("q") ? (
            // On a phone the graph starts on the first screen: the query folds away until asked.
            <details className="cypher-fold">
              <summary className="btn btn-small">Query in Cypher</summary>
              {cypher}
            </details>
          ) : cypher}
          <BloomGraph model={model} catalog={catalog} headingLevel={2} seed={seed} start={params.get("start") ?? undefined}
            setStart={(id) => { setSeed(undefined); set({ start: id }); }} />
        </>
      )}
      </div>
    </div>
  );
}
