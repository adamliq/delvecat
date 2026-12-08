/** Deployment servers in tiers: a second-tier server takes apps from an upstream one and
 * passes them on to its own forwarders (joined when the builds are merged). */
import type { Catalog } from "./catalog";
import { edgeStoreOf } from "./edgeStore";
import type { CatalogBundle, Entity, Instance } from "../generated/catalog";

export interface TierFacts {
  tier?: number;
  upstream?: string;
  upstreamInstance?: string;
  relaysApps?: boolean;
  receivedApps?: string[];
}

export function tierFacts(inst: Instance | undefined): TierFacts | undefined {
  const p = (inst?.properties ?? {}) as Record<string, unknown>;
  const dc = (p.deploymentClient ?? {}) as Record<string, unknown>;
  const tier = typeof p.deploymentTier === "number" ? p.deploymentTier : undefined;
  if (tier === undefined && !dc.upstream) return undefined;
  return {
    tier,
    upstream: typeof dc.upstream === "string" ? dc.upstream : undefined,
    upstreamInstance: typeof dc.upstreamInstance === "string" ? dc.upstreamInstance : undefined,
    relaysApps: typeof dc.relaysApps === "boolean" ? dc.relaysApps : undefined,
    receivedApps: Array.isArray(dc.receivedApps) ? (dc.receivedApps as string[]) : undefined,
  };
}

/** "Deployment server, tier 2 (from acme-ds)" for an instance card, or undefined. */
export function tierLabel(catalog: Catalog, inst: Instance): string | undefined {
  const t = tierFacts(inst);
  if (!t) return undefined;
  const up = t.upstreamInstance ? instName(catalog, t.upstreamInstance) : t.upstream;
  if (t.tier === undefined) return `Deployment server, takes apps from ${up}`;
  return `Deployment server, tier ${t.tier}${t.tier > 1 && up ? ` (from ${up})` : ""}`;
}

export interface DeploymentNeighbour {
  /** The instance in the catalog, when it is there. */
  id?: string;
  name: string;
}

/** A deployment server's upstream server (the one it takes apps from) and its downstream
 * ones (servers that take apps from it), from the whole catalog: tiers are joined when
 * builds are merged; without that, the upstream is known by the address it phones home to. */
export function deploymentNeighbours(
  b: Pick<CatalogBundle, "instances" | "entities">,
  id: string,
): { upstream?: DeploymentNeighbour; downstream: DeploymentNeighbour[] } {
  const name = (i: string) => b.instances.find((x) => x.id === i)?.name ?? i;
  const t = tierFacts(b.instances.find((i) => i.id === id));
  const upstream = t?.upstreamInstance
    ? { id: t.upstreamInstance, name: name(t.upstreamInstance) }
    : t?.upstream
      ? { name: t.upstream }
      : undefined;
  const down = new Set<string>();
  for (const i of b.instances) if (i.id !== id && tierFacts(i)?.upstreamInstance === id) down.add(i.id);
  for (const ds of clientServers(b).get(id) ?? []) down.add(ds);
  return { upstream, downstream: [...down].sort().map((d) => ({ id: d, name: name(d) })) };
}

const clientServersCache = new WeakMap<object, Map<string, Set<string>>>();

/** Per instance, the other deployment servers its deployment clients are (a deployment client
 * on a server that is itself a deployment server): one pass over the objects, once per bundle. */
function clientServers(b: Pick<CatalogBundle, "entities">): Map<string, Set<string>> {
  let m = clientServersCache.get(b.entities);
  if (!m) {
    m = new Map();
    for (const e of b.entities) {
      if (e.type !== "deploymentClient") continue;
      const ds = (e.properties as { deploymentServerInstance?: unknown } | undefined)?.deploymentServerInstance;
      if (typeof ds !== "string" || ds === e.instance) continue;
      let s = m.get(e.instance);
      if (!s) m.set(e.instance, (s = new Set()));
      s.add(ds);
    }
    clientServersCache.set(b.entities, m);
  }
  return m;
}

export const instName = (catalog: Catalog, id: string) =>
  catalog.bundle.instances.find((i) => i.id === id)?.name ?? id;

/** Downstream copies of an upstream deployment app (other tiers). */
export function passedOnTo(catalog: Catalog, app: Entity): Entity[] {
  return catalog
    .edgesFrom(app.id)
    .filter((e) => e.type === "deploys")
    .map((e) => catalog.byId.get(e.to))
    .filter((e): e is Entity => !!e && e.type === "deploymentApp" && e.instance !== app.instance);
}

/** passedOnTo in a bundle, without a catalog's indexes (the whole catalog while one stack is chosen). */
export function passedOnIn(b: Pick<CatalogBundle, "edges" | "entities">, app: Entity): Entity[] {
  const s = edgeStoreOf(b);
  const to = new Set<string>();
  const deploys = s.typeNames.indexOf("deploys"), me = s.ids.indexOf(app.id);
  if (me >= 0) for (let p = 0; p < s.length; p++) if (s.from[p] === me && s.typeOf[p] === deploys) to.add(s.ids[s.to[p]]);
  return b.entities.filter((e) => to.has(e.id) && e.type === "deploymentApp" && e.instance !== app.instance);
}
