import { useEffect, useState } from "react";
import type { Catalog } from "./catalog";
import { flowLater } from "./lineage";

export type Flow = Awaited<ReturnType<typeof flowLater>>;

/** The lineage (flow) index once it is ready, built a part at a time after the page has drawn
 * (hundreds of milliseconds on the largest catalogs); undefined until then. */
export function useFlow(catalog: Catalog): Flow | undefined {
  const [state, setState] = useState<{ catalog: Catalog; flow: Flow } | undefined>();
  useEffect(() => {
    let live = true;
    void flowLater(catalog).then((flow) => { if (live) setState({ catalog, flow }); });
    return () => { live = false; };
  }, [catalog]);
  return state?.catalog === catalog ? state.flow : undefined;
}
