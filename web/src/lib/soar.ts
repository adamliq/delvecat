/**
 * SOAR objects as the pages show them: the names a playbook, an asset or an ES automation
 * rule holds in its properties resolved to the objects they name, what starts a playbook,
 * what sends containers to a label, which playbooks use an asset, and the Browse filters.
 * Every property may be missing (older catalogs, other SOAR versions): each helper copes.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { isDetection } from "./coverage";

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && !!x) : typeof v === "string" && v ? [v] : []);

/** Types a detection named by an automation rule can be. */
const DETECTION_TYPES = ["correlationSearch", "savedSearch"];

/** Property keys that name other SOAR (or ES) objects, per type of the object holding them. */
const REF_KEYS: Record<string, Record<string, readonly string[]>> = {
  soarPlaybook: {
    labels: ["soarLabel"],
    assets: ["soarAsset"],
    apps: ["soarApp"],
    calls: ["soarPlaybook", "soarCustomFunction"],
    subPlaybooks: ["soarPlaybook"],
    playbooks: ["soarPlaybook"],
    customFunctions: ["soarCustomFunction"],
  },
  soarAsset: { app: ["soarApp"], pollLabel: ["soarLabel"] },
  esAutomationRule: { playbooks: ["soarPlaybook"], soarAssets: ["soarAsset"], detections: DETECTION_TYPES },
  responseTemplate: { playbooks: ["soarPlaybook"] },
};

/** The types a property of an object names (undefined: the property names nothing). */
export function soarRefTypes(holderType: string, key: string): readonly string[] | undefined {
  return REF_KEYS[holderType]?.[key];
}

/** The catalog instance a detection or Send to SOAR action sends to, when known. */
export const soarInstanceOf = (e: Entity): string | undefined => str(props(e).soarInstance);

/** "Every label": a playbook that runs on containers of any label. */
export const runsOnAllLabels = (e: Entity): boolean =>
  props(e).runsOnAllLabels === true || strings(props(e).labels).includes("*");

/** A playbook's labels, without "*". */
export const playbookLabels = (e: Entity): string[] => strings(props(e).labels).filter((l) => l !== "*");

/** The object a name in a property stands for: an id, a "repository/name" or a bare name,
 * looked up on the object's own instance (and the SOAR instance it sends to). */
export function resolveSoarRef(catalog: Catalog, from: Entity, types: readonly string[], value: string): Entity | undefined {
  const v = value.trim();
  if (!v) return undefined;
  const direct = catalog.byId.get(v);
  if (direct && types.includes(direct.type)) return direct;
  const slash = v.lastIndexOf("/");
  const repo = slash > 0 ? v.slice(0, slash) : undefined;
  const bare = slash > 0 ? v.slice(slash + 1) : v;
  const instances = [...new Set([from.instance, soarInstanceOf(from)].filter((x): x is string => !!x))];
  for (const inst of instances) {
    for (const t of types) {
      const byId = catalog.byId.get(`${inst}:${t}:${v}`);
      if (byId) return byId;
      const whole = catalog.find(inst, t, v);
      if (whole.length) return whole[0];
      if (!repo) continue;
      const hits = catalog.find(inst, t, bare);
      const exact = hits.find((h) => h.displayName === v || props(h).repository === repo);
      if (exact) return exact;
      // An older catalog that does not say a playbook's repository: the one of that name.
      const unknown = hits.filter((h) => props(h).repository === undefined);
      if (unknown.length === 1) return unknown[0];
    }
  }
  return undefined;
}

const byName = (a: Entity, b: Entity) => (a.displayName ?? a.name).localeCompare(b.displayName ?? b.name) || a.instance.localeCompare(b.instance);

/** At most this many objects are listed for a playbook that runs on every label. */
export const EVERY_LABEL_CAP = 50;

export interface PlaybookStarters {
  title: "Triggered by" | "Called by";
  note: string;
  items: Entity[];
  /** More were found than listed (a playbook on every label). */
  total: number;
  everyLabel: boolean;
}

const RUNNERS = new Set(["esAutomationRule", "responseTemplate", "soarPlaybook"]);

/** A detection that sends to a label counts for a playbook only when it sends to the SOAR
 * the playbook is on (when the detection says where it sends). */
const sendsTo = (d: Entity, pb: Entity) => {
  const inst = soarInstanceOf(d);
  return !inst || inst === pb.instance;
};

/** What starts a playbook. An input playbook runs only when called: the playbooks (and
 * automation rules, response plans) that use it. Otherwise the detections that send
 * containers with one of its labels (any label for "*"), and what runs it by name. */
export function playbookStarters(catalog: Catalog, pb: Entity): PlaybookStarters {
  const items = new Map<string, Entity>();
  const runners = () => catalog.eachEdgeOfType(pb.id, false, "uses", (_x, r) => {
    if (r && RUNNERS.has(r.type)) items.set(r.id, r);
  });
  if (props(pb).playbookType === "input") {
    runners();
    const list = [...items.values()].sort(byName);
    return { title: "Called by", note: "An input playbook runs when another playbook (or an automation rule, a response plan) calls it.", items: list, total: list.length, everyLabel: false };
  }
  const every = runsOnAllLabels(pb);
  let total = 0;
  const addDetection = (d: Entity) => {
    if (items.has(d.id) || !sendsTo(d, pb)) return;
    total++;
    if (!every || items.size < EVERY_LABEL_CAP) items.set(d.id, d);
  };
  const fromLabel = (label: Entity) => catalog.eachEdgeOfType(label.id, false, "triggers", (_x, d) => {
    if (d && isDetection(d)) addDetection(d);
  });
  if (every) {
    for (const l of catalog.ofType("soarLabel")) fromLabel(l);
  } else {
    const names = new Set(playbookLabels(pb));
    const labels = new Map<string, Entity>();
    // Labels that trigger it, and those of its label names: on its own instance when there
    // are any there, else on any.
    catalog.eachEdgeOfType(pb.id, false, "triggers", (_x, l) => { if (l?.type === "soarLabel") labels.set(l.id, l); });
    const named = catalog.ofType("soarLabel").filter((l) => names.has(l.name));
    const here = named.filter((l) => l.instance === pb.instance);
    for (const l of here.length ? here : named) labels.set(l.id, l);
    for (const l of labels.values()) fromLabel(l);
  }
  // Only what names it directly: a wider walk upstream reaches every risk rule through the
  // risk index and the incident rule over it.
  catalog.eachEdgeOfType(pb.id, false, "triggers", (_x, r) => { if (r && isDetection(r)) addDetection(r); });
  const before = items.size;
  runners();
  total += items.size - before;
  const labels = playbookLabels(pb);
  const note = every
    ? "It runs on containers of every label: the detections that send containers to SOAR, and the automation rules, response plans and playbooks that run it."
    : `Detections whose findings carry its label${labels.length === 1 ? "" : "s"} (${labels.join(", ") || "none"}), and the automation rules, response plans and playbooks that run it.`;
  return { title: "Triggered by", note, items: [...items.values()].sort(byName), total, everyLabel: every };
}

export interface LabelSenders {
  /** Detections, automation rules and other objects that send containers with this label. */
  senders: Entity[];
  /** Assets that poll for data and put it in containers with this label. */
  assets: Entity[];
  containers30d?: number;
}

/** What sends containers to a SOAR label. */
export function labelSenders(catalog: Catalog, label: Entity): LabelSenders {
  const senders = new Map<string, Entity>();
  catalog.eachEdgeOfType(label.id, false, "triggers", (_x, o) => { if (o && o.type !== "soarLabel" && o.type !== "soarPlaybook") senders.set(o.id, o); });
  const assets = new Map<string, Entity>();
  catalog.eachEdgeOfType(label.id, false, "feeds", (_x, o) => { if (o?.type === "soarAsset") assets.set(o.id, o); });
  // An asset that names the label it polls into, without the relationship.
  for (const a of catalog.ofType("soarAsset")) {
    if (a.instance === label.instance && str(props(a).pollLabel) === label.name) assets.set(a.id, a);
  }
  const c = (label.usage as Record<string, unknown> | undefined)?.containers30d;
  return { senders: [...senders.values()].sort(byName), assets: [...assets.values()].sort(byName), ...(typeof c === "number" ? { containers30d: c } : {}) };
}

/** The playbooks (and automation rules) that use an asset. */
export function assetUsers(catalog: Catalog, asset: Entity): Entity[] {
  const out = new Map<string, Entity>();
  catalog.eachEdgeOfType(asset.id, false, "uses", (_x, o) => { if (o && o.type !== "soarAsset") out.set(o.id, o); });
  return [...out.values()].sort(byName);
}

/** A playbook's state in SOAR's words: Active or Inactive (undefined when not known). */
export function playbookState(e: Entity): "Active" | "Inactive" | undefined {
  const a = props(e).active;
  if (typeof a === "boolean") return a ? "Active" : "Inactive";
  return e.disabled === undefined ? undefined : e.disabled ? "Inactive" : "Active";
}

/** SOAR types with no on/off state: no Status line on their pages. */
export const STATELESS_TYPES: ReadonlySet<string> = new Set(["soarLabel", "soarRole", "soarCustomFunction"]);

/** An object that lives in SOAR (by its type: the Send to SOAR alert action and the app
 * that holds it are Splunk objects, filed under the SOAR product). */
export const isSoarObject = (e: Entity): boolean => e.type.startsWith("soar");

/** The product an object is counted under: a SOAR object's is SOAR, whatever product the
 * catalog files it under (a SOAR app seen through ES's Mission Control can say ES). */
export const productOf = (e: Entity): Entity["product"] => (isSoarObject(e) ? "soar" : e.product);

/** Where a detection or Send to SOAR action sends: the SOAR server's name and its stack. */
export function soarDestination(e: Entity): { server?: string; instance?: string } | undefined {
  const server = str(props(e).soarServer), instance = soarInstanceOf(e);
  return server || instance ? { server, instance } : undefined;
}

const has = (catalog: Catalog, id: string, out: boolean, type: string, test: (o: Entity | undefined) => boolean) => {
  let hit = false;
  catalog.eachEdgeOfType(id, out, type, (_x, o) => { if (test(o)) { hit = true; return false; } });
  return hit;
};

/** Browse filters for SOAR objects: by label, asset and app (a playbook by those it uses,
 * an asset by its app, a detection by the labels it sends to), playbooks by state, and
 * assets and apps that nothing uses (added to the Usage filter). */
export function soarFacets(catalog: Catalog, usage: (e: Entity) => string[]): Record<string, (e: Entity) => string[]> {
  const uses = (e: Entity, type: string) => {
    const out = new Set<string>();
    catalog.eachEdgeOfType(e.id, true, "uses", (_x, o) => { if (o?.type === type) out.add(o.name); });
    return out;
  };
  let senders: Map<string, string[]> | undefined;
  return {
    soarLabel: (e) => {
      if (e.type === "soarLabel") return [e.name];
      if (e.type === "soarPlaybook") {
        const out = new Set(playbookLabels(e));
        catalog.eachEdgeOfType(e.id, false, "triggers", (_x, o) => { if (o?.type === "soarLabel") out.add(o.name); });
        if (runsOnAllLabels(e)) out.add("(every label)");
        return [...out];
      }
      if (e.type === "soarAsset") {
        const out = new Set<string>(strings(props(e).pollLabel));
        catalog.eachEdgeOfType(e.id, true, "feeds", (_x, o) => { if (o?.type === "soarLabel") out.add(o.name); });
        return [...out];
      }
      // Detections and other senders: the labels they send to (found once, from the labels:
      // facets are counted on every query, over every object).
      if (!senders) {
        senders = new Map();
        for (const l of catalog.ofType("soarLabel")) {
          catalog.eachEdgeOfType(l.id, false, "triggers", (_x, o) => {
            if (!o) return;
            const list = senders!.get(o.id);
            if (!list) senders!.set(o.id, [l.name]);
            else if (!list.includes(l.name)) list.push(l.name);
          });
        }
      }
      return senders.get(e.id) ?? [];
    },
    soarAsset: (e) => {
      if (e.type === "soarAsset") return [e.name];
      if (e.type !== "soarPlaybook" && e.type !== "esAutomationRule") return [];
      const out = uses(e, "soarAsset");
      for (const a of strings(props(e)[e.type === "soarPlaybook" ? "assets" : "soarAssets"])) out.add(a);
      return [...out];
    },
    soarApp: (e) => {
      if (e.type === "soarApp") return [e.name];
      if (e.type === "soarAsset") {
        const out = uses(e, "soarApp");
        for (const a of strings(props(e).app)) out.add(a);
        return [...out];
      }
      if (e.type !== "soarPlaybook") return [];
      const out = uses(e, "soarApp");
      for (const a of strings(props(e).apps)) out.add(a);
      return [...out];
    },
    playbookState: (e) => {
      if (e.type !== "soarPlaybook") return [];
      const s = playbookState(e);
      return s ? [s] : [];
    },
    usage: (e) => {
      const own = usage(e);
      if ((e.type !== "soarAsset" && e.type !== "soarApp") || own.includes("unused")) return own;
      // An app is in use when an asset or a playbook uses it; an asset when a playbook (or
      // an automation rule) does.
      return has(catalog, e.id, false, "uses", (o) => !!o) ? own : [...own, "unused"];
    },
  };
}

const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);

/** A playbook's runs (usage.playbookRuns...), when measured. */
export function playbookRuns(e: Entity): { runs: number; failed?: number; failedPct?: number; lastRun?: string; window?: string } | undefined {
  const u = (e.usage ?? {}) as Record<string, unknown>;
  const runs = num(u.playbookRuns);
  if (runs === undefined) return undefined;
  const failed = num(u.playbookRunsFailed);
  return {
    runs,
    ...(failed !== undefined ? { failed, ...(runs ? { failedPct: Math.round((failed / runs) * 1000) / 10 } : {}) } : {}),
    ...(str(u.lastRun) ? { lastRun: str(u.lastRun) } : {}),
    ...(str(u.runWindow) ? { window: str(u.runWindow) } : {}),
  };
}

/** An asset's connectivity test and polling, when known. */
export function assetState(e: Entity): { connectivity?: "ok" | "failed"; checkedAt?: string; polls?: boolean; pollLabel?: string; pollMinutes?: number } | undefined {
  const o = (props(e).observed ?? {}) as Record<string, unknown>;
  const p = props(e);
  const c = o.connectivity === "ok" || o.connectivity === "failed" ? (o.connectivity as "ok" | "failed") : undefined;
  const out = {
    ...(c ? { connectivity: c } : {}),
    ...(str(o.connectivityCheckedAt) ? { checkedAt: str(o.connectivityCheckedAt) } : {}),
    ...(typeof p.polls === "boolean" ? { polls: p.polls } : {}),
    ...(str(p.pollLabel) ? { pollLabel: str(p.pollLabel) } : {}),
    ...(num(p.pollIntervalMinutes) !== undefined ? { pollMinutes: num(p.pollIntervalMinutes) } : {}),
  };
  return Object.keys(out).length ? out : undefined;
}
