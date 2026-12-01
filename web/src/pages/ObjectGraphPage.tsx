import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { BloomGraph } from "../components/BloomGraph";
import { CypherPanel } from "../components/CypherPanel";
import { useCatalog } from "../lib/CatalogContext";
import { objectModel } from "../lib/objectGraph";

/** Every object and relationship, explored one hop at a time from any starting object, or
 * found with a Cypher query and drawn. */
export function ObjectGraphPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useSearchParams();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  // A query's results drawn instead of a starting object, until another start is picked.
  const [seed, setSeed] = useState<{ key: string; ids: string[] } | undefined>();
  const [queryOpen, setQueryOpen] = useState(!!params.get("q"));
  // A query link followed while on the page opens the query window.
  const q = params.get("q");
  useEffect(() => { if (q) setQueryOpen(true); }, [q]);
  const set = (changes: Record<string, string | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    setParams(next, { replace: true });
  };
  return (
    <div className="objectgraph-page">
      <h1>Object graph</h1>
      <p className="muted small">Start from any object and bloom out over every relationship the catalog has, deployment servers included: what an app contains, what a role grants, what a lookup is used by, which classes a deployment server has. Objects are placed by area, left to right; many neighbours of one type come as one bundle to open a few at a time. Or ask in Cypher and draw the answer.</p>
      <details className="cypher-details" open={queryOpen} onToggle={(e) => setQueryOpen((e.target as HTMLDetailsElement).open)}>
        <summary className="btn btn-small">Query in Cypher</summary>
        {queryOpen && (
          <CypherPanel catalog={catalog} query={params.get("q") ?? ""} setQuery={(q) => set({ q })}
            onShow={(ids, key) => setSeed({ ids, key })} />
        )}
      </details>
      <BloomGraph model={model} catalog={catalog} headingLevel={2} seed={seed} start={params.get("start") ?? undefined}
        setStart={(id) => { setSeed(undefined); set({ start: id }); }} />
    </div>
  );
}
