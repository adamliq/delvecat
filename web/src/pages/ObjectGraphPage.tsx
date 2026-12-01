import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { BloomGraph } from "../components/BloomGraph";
import { useCatalog } from "../lib/CatalogContext";
import { objectModel } from "../lib/objectGraph";

/** Every object and relationship, explored one hop at a time from any starting object. */
export function ObjectGraphPage() {
  const { catalog } = useCatalog();
  const [params, setParams] = useSearchParams();
  const model = useMemo(() => objectModel(catalog), [catalog]);
  return (
    <div className="objectgraph-page">
      <h1>Object graph</h1>
      <p className="muted small">Start from any object and bloom out over every relationship the catalog has: what an app contains, what a role grants, what a lookup is used by, what a correlation search reads. Objects are placed by area, left to right; many neighbours of one type come as one bundle to open a few at a time.</p>
      <BloomGraph model={model} catalog={catalog} headingLevel={2} start={params.get("start") ?? undefined}
        setStart={(id) => { const next = new URLSearchParams(params); if (id) next.set("start", id); else next.delete("start"); setParams(next, { replace: true }); }} />
    </div>
  );
}
