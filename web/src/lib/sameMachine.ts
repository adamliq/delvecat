/**
 * Objects that are the same machine: a host seen in the data, the forwarder that sends it,
 * the deployment client a deployment server manages, a Stream forwarder, and a Splunk
 * server's own name. Splunk does not say they are one machine; the names do. The build
 * matches them within each stack (ingestion ``machines.py``): ``sameMachine`` links between
 * the objects, ``splunkServerOf`` on one that is a Splunk server of its stack, and
 * ``ambiguousMachineName`` on a short name several full names of its stack have (linked to
 * none of them), and ``machineGroupTooLarge`` on each of more than 12 objects with one name
 * (not one machine's roles: none linked).
 */
import type { Entity, Instance } from "../generated/catalog";
import type { Catalog } from "./catalog";

export interface SameMachine {
  /** Other objects of the stack that are this machine. */
  objects: Entity[];
  /** Splunk servers of the stack whose own name it is. */
  servers: Instance[];
  /** A short name that several full names of the stack have: not linked. */
  ambiguous?: { short: string; names: number };
  /** More objects have this name than one machine has roles (over 12): not linked. */
  tooMany?: number;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

/** The other objects (and Splunk servers) that are the same machine as this one. */
export function sameMachine(catalog: Catalog, e: Entity): SameMachine {
  const p = props(e);
  const objects: Entity[] = [];
  // Only this type of relationship: an index's or sourcetype's others run to millions.
  catalog.eachEdgeOfType(e.id, true, "sameMachine", (_x, o) => { if (o) objects.push(o); });
  catalog.eachEdgeOfType(e.id, false, "sameMachine", (_x, o) => { if (o) objects.push(o); });
  const ids = Array.isArray(p.splunkServerOf) ? (p.splunkServerOf as string[]) : [];
  const servers = ids.map((id) => catalog.bundle.instances.find((i) => i.id === id)).filter((i): i is Instance => !!i);
  const names = typeof p.ambiguousMachineName === "number" ? p.ambiguousMachineName : 0;
  const short = (typeof p.hostname === "string" && p.hostname ? p.hostname : e.name).toLowerCase();
  const tooMany = typeof p.machineGroupTooLarge === "number" ? p.machineGroupTooLarge : 0;
  return { objects, servers, ...(names ? { ambiguous: { short, names } } : {}), ...(tooMany ? { tooMany } : {}) };
}
