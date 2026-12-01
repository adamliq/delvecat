/**
 * The build already links a deployment client, forwarder or Stream forwarder to the host of
 * the same name (it feeds it: link.py). This adds what that leaves out: the roles of one
 * machine to each other (its forwarder and its deployment client), and a Splunk server's own
 * name; and it leaves IP addresses out.
 *
 * Objects that are the same machine, found by name: a host seen in the data, the forwarder
 * that sends it, the deployment client a deployment server manages, a Stream forwarder, and
 * a Splunk server's own name (its logs carry it as their host). Splunk does not say they are
 * one machine; the names do, so every link here is marked as matched by name.
 *
 * Names match regardless of case, on the full name or the short name before the first dot
 * (web01 and web01.corp.example). IP addresses and loopback names are left out (an address
 * is not a name, and many machines can report the same one), and so are types that are
 * not machines (an app called "Splunk" is not the host "splunk").
 */
import type { Entity, Instance } from "../generated/catalog";
import type { Catalog } from "./catalog";

export const MACHINE_TYPES = ["host", "forwarder", "deploymentClient", "streamForwarder"] as const;
const MACHINE = new Set<string>(MACHINE_TYPES);

const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)$/i;
const LOOPBACK = new Set(["localhost", "localhost.localdomain", "127.0.0.1", "::1"]);

/** The name a machine is matched by, or undefined for one that is not a name. */
export function machineKey(name: string | undefined | null): string | undefined {
  const n = (name ?? "").trim().toLowerCase();
  if (!n || LOOPBACK.has(n) || IP.test(n)) return undefined;
  return n.split(".")[0] || undefined;
}

export interface SameMachine {
  /** Other objects with the machine's name. */
  objects: Entity[];
  /** Splunk servers whose own name it is (their stacks). */
  servers: Instance[];
}

const nameOf = (e: Entity) => {
  const h = (e.properties as Record<string, unknown> | undefined)?.hostname;
  return typeof h === "string" && h ? h : e.name;
};

interface Index { byKey: Map<string, Entity[]>; servers: Map<string, Instance[]> }
const indexes = new WeakMap<Catalog, Index>();
function indexOf(catalog: Catalog): Index {
  let ix = indexes.get(catalog);
  if (ix) return ix;
  ix = { byKey: new Map(), servers: new Map() };
  for (const t of MACHINE_TYPES) {
    for (const e of catalog.ofType(t)) {
      // The hostname the machine reports (a deployment client's), else its name, as the
      // build's host links do.
      const k = machineKey(nameOf(e));
      if (!k) continue;
      const l = ix.byKey.get(k);
      if (l) l.push(e); else ix.byKey.set(k, [e]);
    }
  }
  for (const inst of catalog.bundle.instances) {
    const p = (inst.properties ?? {}) as Record<string, unknown>;
    for (const n of new Set([p.serverName, p.host].filter((x): x is string => typeof x === "string"))) {
      const k = machineKey(n);
      if (!k) continue;
      const l = ix.servers.get(k);
      if (l) { if (!l.includes(inst)) l.push(inst); } else ix.servers.set(k, [inst]);
    }
  }
  indexes.set(catalog, ix);
  return ix;
}

/** The other objects (and Splunk servers) that are the same machine as this one. */
export function sameMachine(catalog: Catalog, e: Entity): SameMachine {
  if (!MACHINE.has(e.type)) return { objects: [], servers: [] };
  const k = machineKey(nameOf(e));
  if (!k) return { objects: [], servers: [] };
  const ix = indexOf(catalog);
  return {
    objects: (ix.byKey.get(k) ?? []).filter((x) => x.id !== e.id),
    servers: ix.servers.get(k) ?? [],
  };
}

/** Every group of two or more objects that are one machine (for queries). */
export function machineGroups(catalog: Catalog): Entity[][] {
  return [...indexOf(catalog).byKey.values()].filter((g) => g.length > 1);
}
