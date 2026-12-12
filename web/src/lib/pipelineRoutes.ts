/**
 * Edge and Ingest Processor pipelines as routing steps of the data flow: what each reads, the
 * indexes its events land in, and whether it filters. Kept apart from the data flow model so
 * the flow graph can use it without loading that model.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

/** An Edge or Ingest Processor pipeline (from the build or imported on the Build page): what it reads, where its events
 * go, and whether it may drop some. It processes events before they are indexed. */
export interface PipelineRoute {
  pipeline: Entity;
  /** The sourcetypes, hosts and indexes its source rules (or preview partition) match. */
  reads: Entity[];
  sourcetypes: Entity[];
  /** The indexes its events land in: one its SPL2 sets, else those of what it reads. */
  toIndexes: Entity[];
  /** Its production destination's name, as the pipeline says. */
  destination?: string;
  /** Its SPL2 filters (where): events it does not keep are dropped. */
  filters: boolean;
  /** Published (running) or not; unknown when only the detail export was imported. */
  published?: boolean;
  /** Which processor runs it: Edge Processor pipelines run before data leaves the network. */
  processor: "Ingest Processor" | "Edge Processor" | "Pipeline";
}

const routes = new WeakMap<Catalog, PipelineRoute[]>();

const SPL2_INDEX = /\beval\s+(?:[^|]*,\s*)?index\s*=\s*"([^"]+)"/gi;
const SPL2_WHERE = /\|\s*where\b/i;

/** Ingest Processor pipelines as routing steps: what each reads and the indexes it sends to. */
export function pipelineRoutes(catalog: Catalog): PipelineRoute[] {
  const had = routes.get(catalog);
  if (had) return had;
  const list = catalog.ofType("dmPipeline").map((p): PipelineRoute => {
    const props = (p.properties ?? {}) as { pipelineDetail?: { spl2?: string; destination?: { name?: string } }; published?: boolean; runtime?: string };
    const runtime = String(props.runtime ?? "").toUpperCase();
    const processor = runtime === "EDGE" ? "Edge Processor" : runtime === "INGEST" || runtime === "CLOUD" ? "Ingest Processor" : "Pipeline";
    const d = props.pipelineDetail ?? {};
    const reads: Entity[] = [];
    catalog.eachEdgeOfType(p.id, true, "reads", (_x, e) => { if (e && (e.type === "sourcetype" || e.type === "host" || e.type === "index")) reads.push(e); });
    const sourcetypes = reads.filter((e) => e.type === "sourcetype");
    const spl2 = d.spl2 ?? "";
    const set = [...spl2.matchAll(SPL2_INDEX)].map((m) => m[1]);
    const to = new Map<string, Entity>();
    if (set.length) {
      for (const name of set) for (const ix of catalog.find(p.instance, "index", name)) to.set(ix.id, ix);
    } else {
      for (const e of reads) {
        if (e.type === "index") to.set(e.id, e);
        else if (e.type === "sourcetype") catalog.eachEdgeOfType(e.id, true, "feeds", (_x, ix) => { if (ix?.type === "index") to.set(ix.id, ix); });
      }
    }
    return {
      pipeline: p, reads, sourcetypes, toIndexes: [...to.values()].sort((a, b) => a.name.localeCompare(b.name)),
      ...(d.destination?.name ? { destination: d.destination.name } : {}),
      filters: SPL2_WHERE.test(spl2),
      ...(typeof props.published === "boolean" ? { published: props.published } : {}),
      processor,
    };
  }).sort((a, b) => a.pipeline.name.localeCompare(b.pipeline.name));
  routes.set(catalog, list);
  return list;
}
