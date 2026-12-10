/**
 * Deployment servers as objects of the catalog (type "deploymentServer"), so they can be
 * browsed, searched and opened like any other: one for each stack that has server classes or
 * deployment apps, with the id the deployment graph gives them ("deploymentServer:<stack>").
 * Made when the catalog is loaded, from what the build already collected; nothing new is read.
 */
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { edgeStoreOf, rebundle } from "./edgeStore";
import { tierFacts } from "./tiers";

export const DEPLOYMENT_SERVER = "deploymentServer";
export const deploymentServerId = (instance: string) => `${DEPLOYMENT_SERVER}:${instance}`;
const OWN = new Set(["serverClass", "deploymentApp", "deploymentClient"]);

/** The bundle with a deployment server for each stack that has server classes or deployment
 * apps: its tier, counts of server classes, apps and clients; it contains its classes and
 * apps, and its clients use it. A bundle that has them already (or no deployment server) is returned as it is. */
export function withDeploymentServers<T extends CatalogBundle>(bundle: T): T {
  const count = new Map<string, Record<string, number>>();
  const contained = new Map<string, string[]>();
  const clientsOf = new Map<string, string[]>();
  for (const e of bundle.entities) {
    if (!OWN.has(e.type)) continue;
    const c = count.get(e.instance) ?? { serverClasses: 0, deploymentApps: 0, clients: 0 };
    if (e.type === "serverClass") c.serverClasses++;
    else if (e.type === "deploymentApp") c.deploymentApps++;
    else c.clients++;
    count.set(e.instance, c);
    if (e.type === "deploymentClient") (clientsOf.get(e.instance) ?? clientsOf.set(e.instance, []).get(e.instance)!).push(e.id);
    else (contained.get(e.instance) ?? contained.set(e.instance, []).get(e.instance)!).push(e.id);
  }
  const have = new Set(bundle.entities.filter((e) => (e.type as string) === DEPLOYMENT_SERVER).map((e) => e.id));
  const added: Entity[] = [];
  const edges: Edge[] = [];
  for (const [instance, c] of count) {
    // Clients alone (a stack that only phones home) are not a deployment server.
    if (!c.serverClasses && !c.deploymentApps) continue;
    const id = deploymentServerId(instance);
    if (have.has(id)) continue;
    const inst = bundle.instances.find((i) => i.id === instance);
    const tier = tierFacts(inst)?.tier;
    added.push({
      id,
      type: DEPLOYMENT_SERVER as Entity["type"],
      name: inst?.name ?? instance,
      product: "deploymentServer",
      instance,
      description: "The stack's deployment server: its server classes, deployment apps and clients.",
      properties: { ...(tier !== undefined ? { tier } : {}), ...c },
    } as Entity);
    for (const to of contained.get(instance) ?? []) edges.push({ from: id, to, type: "contains" } as Edge);
    // Each client phones home to it.
    for (const from of clientsOf.get(instance) ?? []) edges.push({ from, to: id, type: "uses" } as Edge);
  }
  if (!added.length) return bundle;
  const out = rebundle(bundle, { entities: [...bundle.entities, ...added] } as Partial<T>, edgeStoreOf(bundle).concat(edges));
  const key = contentKey(bundle);
  return withContentKey(out, key && `${key}:ds`);
}
