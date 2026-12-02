import { useMemo, useState } from "react";
import { BloomGraph } from "../components/BloomGraph";
import { CypherPanel } from "../components/CypherPanel";
import { useCatalog } from "../lib/CatalogContext";
import { objectModel } from "../lib/objectGraph";
import { useHistoryParams } from "../lib/urlState";

/** Every object and relationship, explored one hop at a time from any starting object, or
 * found with a Cypher query and drawn. */
export function ObjectGraphPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useHistoryParams();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  // A query's results drawn instead of a starting object, until another start is picked.
  const [seed, setSeed] = useState<{ key: string; ids: string[] } | undefined>();
  const set = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    setParams(next);
  };
  return (
    <div className="objectgraph-page">
      <h1>Object graph</h1>
      {/* Folded: the graph and its query bar come first. */}
      <details className="graph-about small muted">
        <summary>About this graph</summary>
        <p>Start from any object and bloom out over every relationship the catalog has, deployment servers included: what an app contains, what a role grants, what a lookup is used by, which classes a deployment server has. Many neighbours of one type come as one bundle to open a few at a time; an object&apos;s panel expands one relationship at a time too. Arrows go the way relationships are stored, as Cypher matches them (or the way data flows, if you choose). Or ask in Cypher above the graph: what it finds is drawn.</p>
      </details>
      <CypherPanel docked catalog={catalog} query={params.get("q") ?? ""} setQuery={(q) => set({ q })}
        onShow={(ids, key) => setSeed({ ids, key })} />
      <BloomGraph model={model} catalog={catalog} headingLevel={2} seed={seed} start={params.get("start") ?? undefined}
        setStart={(id) => { setSeed(undefined); set({ start: id }); }} />
    </div>
  );
}
