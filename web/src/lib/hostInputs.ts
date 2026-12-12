import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { inOrder } from "./order";

export interface HostInput {
  input: Entity;
  /** Where the input reads from: its full path, port or stanza. */
  path: string;
  sourcetypes: Entity[];
  indexes: Entity[];
  /** "deployed": an app deployed to this machine carries it; "sourcetype": it writes a
   * sourcetype and index this host sends (no deployment record for the machine). */
  how: "deployed" | "sourcetype";
  /** The deployment client or forwarder on the machine, for "deployed". */
  via?: Entity;
}

/** Per catalog: sourcetype name -> the inputs that feed one of that name (built once). */
const bySourcetype = new WeakMap<Catalog, Map<string, Entity[]>>();
function inputsBySourcetype(catalog: Catalog): Map<string, Entity[]> {
  let m = bySourcetype.get(catalog);
  if (!m) {
    m = new Map();
    for (const input of catalog.ofType("input")) {
      catalog.eachEdgeOfType(input.id, true, "feeds", (_x, o) => {
        if (o?.type !== "sourcetype") return;
        const l = m!.get(o.name);
        if (!l) m!.set(o.name, [input]); else if (!l.includes(input)) l.push(input);
      });
    }
    bySourcetype.set(catalog, m);
  }
  return m;
}

const linked = (catalog: Catalog, id: string, type: string, out: boolean) => {
  const es: Entity[] = [];
  catalog.eachEdgeOfType(id, out, type, (_x, o) => { if (o) es.push(o); });
  return es;
};

/** The stanza of an input with its kind: monitor:///var/log/x, tcp://9997, ... */
export const inputPath = (input: Entity): string => {
  const stanza = (input.properties as { stanza?: unknown } | undefined)?.stanza;
  return typeof stanza === "string" ? stanza : input.name;
};

const MACHINE = new Set(["deploymentClient", "forwarder"]);

/** Inputs that collect a host's events: those deployed to its machine (through the deployment
 * client or forwarder on it), else those writing a sourcetype and index the host sends. For a
 * forwarder or deployment client, the inputs deployed to it. */
export function hostInputs(catalog: Catalog, host: Entity): HostInput[] {
  if (host.type !== "host" && !MACHINE.has(host.type)) return [];
  const out = new Map<string, HostInput>();
  const row = (input: Entity, how: HostInput["how"], via?: Entity): HostInput => {
    const fed = linked(catalog, input.id, "feeds", true);
    return {
      input, path: inputPath(input), how, via,
      sourcetypes: fed.filter((x) => x.type === "sourcetype"),
      indexes: fed.filter((x) => x.type === "index"),
    };
  };
  const machines = MACHINE.has(host.type) ? [host, ...linked(catalog, host.id, "sameMachine", true).filter((x) => MACHINE.has(x.type))]
    : linked(catalog, host.id, "sameMachine", false).filter((x) => MACHINE.has(x.type));
  for (const m of machines) {
    const apps = linked(catalog, m.id, "deploys", false).filter((x) => x.type === "deploymentApp");
    for (const app of apps) {
      for (const input of linked(catalog, app.id, "deploys", true)) {
        if (input.type === "input" && !out.has(input.id)) out.set(input.id, row(input, "deployed", m));
      }
    }
  }
  if (!out.size && host.type === "host") {
    const sent = linked(catalog, host.id, "feeds", true);
    const sts = new Set(sent.filter((x) => x.type === "sourcetype").map((x) => x.name));
    const idx = new Set(sent.filter((x) => x.type === "index").map((x) => x.name));
    if (sts.size) {
      const byName = inputsBySourcetype(catalog);
      const candidates = new Set([...sts].flatMap((n) => byName.get(n) ?? []));
      for (const input of candidates) {
        const r = row(input, "sourcetype");
        // A matching sourcetype and a matching index: an input naming no index matches
        // too many (every syslog input everywhere) to be a lead.
        if (r.sourcetypes.some((s) => sts.has(s.name)) && (!idx.size || r.indexes.some((i) => idx.has(i.name)))) out.set(input.id, r);
      }
    }
  }
  // An input deployed to several stacks links each stack's sourcetype: name them once.
  const once = (es: Entity[]) => [...new Map(es.map((e) => [e.name, e])).values()];
  // The same input on several stacks (a HEC token on each search head) is one row: the
  // host's own stack's copy when there is one.
  const rows = new Map<string, HostInput>();
  for (const r0 of out.values()) {
    const r = { ...r0, sourcetypes: once(r0.sourcetypes), indexes: once(r0.indexes) };
    const k = `${r.path}\u0000${r.sourcetypes.map((x) => x.name).join()}\u0000${r.indexes.map((x) => x.name).join()}`;
    const had = rows.get(k);
    if (!had || (had.input.instance !== host.instance && r.input.instance === host.instance)) rows.set(k, r);
  }
  return [...rows.values()].sort((a, b) => inOrder(a.path, b.path));
}
