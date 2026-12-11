/** Tests: the demo catalog (public/catalog, built by `make demo`) with its shards read in. */
import { readFileSync } from "node:fs";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { expandBundle, expandEdges, type EdgeTable } from "./catalog";

export function demoBundle(dir = new URL("../../public/catalog/", import.meta.url)): CatalogBundle {
  const read = (p: string) => JSON.parse(readFileSync(new URL(p, dir), "utf8"));
  const m = read("catalog.json") as CatalogBundle & { shards?: { path: string; kind: string }[] };
  const entities = [...m.entities];
  const edges = [...m.edges];
  for (const sh of m.shards ?? []) {
    const body = read(sh.path);
    if (body.edgeTable) expandEdges(body.edgeTable as EdgeTable, edges);
    else for (const x of body[sh.kind]) (sh.kind === "entities" ? entities : edges).push(x);
  }
  const { shards: _s, ...rest } = m;
  void _s;
  return expandBundle({ ...rest, entities, edges });
}

/** An Edge Processor as two stacks report it (the demo build no longer collects Data Management). */
export function edgeProcessors(): Entity[] {
  return ["acme", "acme-stg"].map((instance) => ({
    id: `${instance}:dmEdgeProcessor:edge-processor-prod`,
    type: "dmEdgeProcessor",
    name: "edge-processor-prod",
    product: "splunk",
    instance,
    description: "Production Edge Processor",
    properties: { processorId: "ep-789xyz", defaultDestination: "main_indexer", hecEnabled: true, s2sTls: "NON_SECURE" },
  }) as unknown as Entity);
}

/** The demo catalog with edgeProcessors() added. */
export function demoBundleWithEdge(): CatalogBundle {
  const b = demoBundle();
  return { ...b, entities: [...b.entities, ...edgeProcessors()] };
}
