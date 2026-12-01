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

/** A machine name to match, lower case, or undefined for one that is not a name (an IP
 * address, loopback). */
export function machineName(name: string | undefined | null): string | undefined {
  const n = (name ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!n || LOOPBACK.has(n) || IP.test(n)) return undefined;
  return n;
}

/** The short name of a machine name (before the first dot). */
export const machineKey = (name: string | undefined | null): string | undefined => machineName(name)?.split(".")[0] || undefined;

export interface SameMachine {
  /** Other objects with the machine's name. */
  objects: Entity[];
  /** Splunk servers whose own name it is (their stacks). */
  servers: Instance[];
  /** A short name that several full names in different domains have: not linked. */
  ambiguous?: { short: string; names: number };
}

const nameOf = (e: Entity) => {
  const h = (e.properties as Record<string, unknown> | undefined)?.hostname;
  return typeof h === "string" && h ? h : e.name;
};

interface Index {
  /** Objects by the machine they are (a full name, or a short name nothing longer has). */
  byMachine: Map<string, Entity[]>;
  machineOf: Map<string, string>;
  /** Short names several full names share: the objects named only by them. */
  ambiguous: Map<string, number>;
  servers: Map<string, Instance[]>;
}
const indexes = new WeakMap<Catalog, Index>();

/**
 * Which machine each object is. Two full names (with a domain) are one machine only when they
 * are the same name: srv.site1.example and srv.site2.example are two. A short name (no
 * domain) is the machine of the one full name that has it, else of itself; when several full
 * names have it, it could be any of them, and is linked to none.
 */
function indexOf(catalog: Catalog): Index {
  let ix = indexes.get(catalog);
  if (ix) return ix;
  ix = { byMachine: new Map(), machineOf: new Map(), ambiguous: new Map(), servers: new Map() };
  const objects: [Entity, string][] = [];
  const fulls = new Map<string, Set<string>>(); // short name -> full names with it
  for (const t of MACHINE_TYPES) {
    for (const e of catalog.ofType(t)) {
      // The hostname the machine reports (a deployment client's), else its name, as the
      // build's host links do.
      const n = machineName(nameOf(e));
      if (!n) continue;
      objects.push([e, n]);
      if (n.includes(".")) {
        const k = n.split(".")[0];
        let f = fulls.get(k);
        if (!f) fulls.set(k, (f = new Set()));
        f.add(n);
      }
    }
  }
  // Splunk servers' own names are full names too (a short host name resolves to one).
  const serverNames: [Instance, string][] = [];
  for (const inst of catalog.bundle.instances) {
    const p = (inst.properties ?? {}) as Record<string, unknown>;
    for (const name of new Set([p.serverName, p.host].filter((x): x is string => typeof x === "string"))) {
      const n = machineName(name);
      if (!n) continue;
      serverNames.push([inst, n]);
      if (n.includes(".")) {
        const k = n.split(".")[0];
        let f = fulls.get(k);
        if (!f) fulls.set(k, (f = new Set()));
        f.add(n);
      }
    }
  }
  const resolve = (n: string): string | undefined => {
    if (n.includes(".")) return n;
    const f = fulls.get(n);
    if (!f) return n; // only short names: they are one
    if (f.size === 1) return [...f][0];
    return undefined; // which one? none
  };
  for (const [e, n] of objects) {
    const m = resolve(n);
    if (!m) { ix.ambiguous.set(n, fulls.get(n)!.size); continue; }
    ix.machineOf.set(e.id, m);
    const l = ix.byMachine.get(m);
    if (l) l.push(e); else ix.byMachine.set(m, [e]);
  }
  for (const [inst, n] of serverNames) {
    const m = resolve(n);
    if (!m) continue;
    const l = ix.servers.get(m);
    if (l) { if (!l.includes(inst)) l.push(inst); } else ix.servers.set(m, [inst]);
  }
  indexes.set(catalog, ix);
  return ix;
}

/** The other objects (and Splunk servers) that are the same machine as this one. */
export function sameMachine(catalog: Catalog, e: Entity): SameMachine {
  if (!MACHINE.has(e.type)) return { objects: [], servers: [] };
  const ix = indexOf(catalog);
  const m = ix.machineOf.get(e.id);
  if (!m) {
    const n = machineName(nameOf(e));
    const amb = n && ix.ambiguous.get(n);
    return { objects: [], servers: [], ...(amb ? { ambiguous: { short: n, names: amb } } : {}) };
  }
  return {
    objects: (ix.byMachine.get(m) ?? []).filter((x) => x.id !== e.id),
    servers: ix.servers.get(m) ?? [],
  };
}

/** Every group of two or more objects that are one machine (for queries). */
export function machineGroups(catalog: Catalog): Entity[][] {
  return [...indexOf(catalog).byMachine.values()].filter((g) => g.length > 1);
}
