/**
 * The same knowledge object on several stacks, told the same or not by the fingerprint of
 * its settings: a hash the build makes of everything Splunk reports for it (the settings
 * themselves are not stored, so it also covers those the catalog does not keep). Whether
 * it is enabled, and who may read or change it, are compared apart, from the catalog.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { wholeCatalog } from "./stacks";
import { inOrder } from "./order";

export type Fingerprint = NonNullable<Entity["fingerprint"]>;
/** "unknown": not compared (a stack built before fingerprints, or by other rules). */
export type Sameness = "same" | "different" | "unknown";

/** Parts of a saved search's settings, as the build names them, in this order. */
export const PARTS: [string, string][] = [
  ["search", "search and schedule"],
  ["alert", "alert"],
  ["actions", "actions"],
  ["dispatch", "dispatch"],
  ["summary", "summaries"],
  ["display", "display"],
];
const PART_ORDER = new Map(PARTS.map(([id], i) => [id, i]));
export const partLabel = (id: string) => PARTS.find(([p]) => p === id)?.[1] ?? id;

/** An object's name on any stack: its id without the stack's. */
export function acrossKey(e: Pick<Entity, "id" | "instance">): string {
  const prefix = `${e.instance}:`;
  return e.id.startsWith(prefix) ? e.id.slice(prefix.length) : e.id;
}

export function sameness(a?: Fingerprint, b?: Fingerprint): Sameness {
  if (!a || !b || a.v !== b.v) return "unknown";
  return a.all === b.all ? "same" : "different";
}

/** The parts of a saved search's settings that differ (none known for other objects). */
export function differingParts(a?: Fingerprint, b?: Fingerprint): string[] {
  if (!a?.groups || !b?.groups || a.v !== b.v) return [];
  const names = new Set([...Object.keys(a.groups), ...Object.keys(b.groups)]);
  return [...names]
    .filter((n) => a.groups?.[n] !== b.groups?.[n])
    .sort((x, y) => (PART_ORDER.get(x) ?? 99) - (PART_ORDER.get(y) ?? 99));
}

const roles = (e: Entity) => `${e.sharing ?? ""}|${(e.permissions?.read ?? []).join(",")}|${(e.permissions?.write ?? []).join(",")}`;

/** How two copies of an object compare: settings, enabled or not, sharing and roles. */
export interface Comparison {
  state: Sameness;
  parts: string[];
  enabledDiffers: boolean;
  permissionsDiffer: boolean;
}

export function compare(a: Entity, b: Entity): Comparison {
  return {
    state: sameness(a.fingerprint, b.fingerprint),
    parts: differingParts(a.fingerprint, b.fingerprint),
    enabledDiffers: !!a.disabled !== !!b.disabled,
    permissionsDiffer: roles(a) !== roles(b),
  };
}

/** Every stack's objects by id: the whole catalog, also while one stack is chosen. */
const indexes = new WeakMap<CatalogBundle, Map<string, Entity>>();
function byId(bundle: CatalogBundle): Map<string, Entity> {
  const whole = wholeCatalog(bundle);
  let index = indexes.get(whole);
  if (!index) {
    // Only the types compared across stacks: a map of every object is slow and large at scale.
    index = new Map();
    for (const e of whole.entities) if (FINGERPRINTED_TYPES.has(e.type)) index.set(e.id, e);
    indexes.set(whole, index);
  }
  return index;
}

export interface Counterpart extends Comparison {
  instance: string;
  /** The stack's name. */
  name: string;
  /** The same object there; none when that stack does not have it. */
  entity?: Entity;
}

/** Types of objects a build fingerprints (what Splunk reports settings for): compared
 * whether or not a given copy has one (a stack built before fingerprints has none). */
export const FINGERPRINTED_TYPES: ReadonlySet<Entity["type"]> = new Set<Entity["type"]>([
  "savedSearch", "correlationSearch", "scheduledView", "dashboard", "macro", "searchCommand", "eventtype",
  "fieldExtraction", "fieldAlias", "calculatedField", "automaticLookup", "transform", "lookup", "kvCollection",
  "dataModel", "workflowAction", "navMenu", "timeRange", "panel", "visualization", "input", "federatedIndex",
  "addOnAccount", "sourcetype",
]);

/** Whether ``e`` is compared by its settings: of a type that gets fingerprints, and not a
 * lookup file (its rows are data, not settings). */
export function comparedBySettings(e: Pick<Entity, "type" | "properties">): boolean {
  if (!FINGERPRINTED_TYPES.has(e.type)) return false;
  return !(e.type === "lookup" && (e.properties as { kind?: string } | undefined)?.kind === "file");
}

/** Kinds of instance that have knowledge objects (not SOAR or UBA): the stacks compared. */
const SPLUNK_KINDS = new Set(["splunkEnterprise", "splunkCloud", "deploymentServer"]);

/** The catalog's Splunk stacks (SOAR and UBA have no knowledge objects to compare). */
export function splunkStacks(bundle: CatalogBundle): CatalogBundle["instances"] {
  return wholeCatalog(bundle).instances.filter((i) => SPLUNK_KINDS.has(String(i.kind)));
}

/** Whether any object of the catalog has a fingerprint (else none was built by 0.51+). */
export function hasFingerprints(bundle: CatalogBundle, stacks?: string[]): boolean {
  return wholeCatalog(bundle).entities.some((e) => e.fingerprint && (!stacks || stacks.includes(e.instance)));
}

/** The Stacks page's address after choosing ``value`` for ``key``: the stacks shown are
 * written in too (so the address keeps them), but never over the one being chosen. */
export function withChoice(params: URLSearchParams, a: string, b: string, key: string, value: string): URLSearchParams {
  const next = new URLSearchParams(params);
  if (value) next.set(key, value);
  else next.delete(key);
  if (key !== "a") next.set("a", a);
  if (key !== "b") next.set("b", b);
  // Stack B chosen as A: B goes back to its default (the other stacks' first).
  if (key === "a" && next.get("b") === value) next.delete("b");
  return next;
}

/** The same object on each other stack of the catalog (missing ones too), when it is an
 * object compared by its settings. */
const fingerprinted = new WeakMap<CatalogBundle, boolean>();
function anyFingerprint(bundle: CatalogBundle): boolean {
  const whole = wholeCatalog(bundle);
  let any = fingerprinted.get(whole);
  if (any === undefined) fingerprinted.set(whole, (any = hasFingerprints(whole)));
  return any;
}

export function onOtherStacks(bundle: CatalogBundle, e: Entity): Counterpart[] {
  if (!comparedBySettings(e)) return [];
  const stacks = splunkStacks(bundle);
  // A catalog built before fingerprints: nothing to say, rather than "Not compared" everywhere.
  if (stacks.length < 2 || !anyFingerprint(bundle)) return [];
  const index = byId(bundle);
  const key = acrossKey(e);
  const out = stacks
    .filter((i) => i.id !== e.instance)
    .map((i): Counterpart => {
      const other = index.get(`${i.id}:${key}`);
      const name = i.name ?? i.id;
      if (!other) return { instance: i.id, name, state: "unknown", parts: [], enabledDiffers: false, permissionsDiffer: false };
      return { instance: i.id, name, entity: other, ...compare(e, other) };
    });
  return out;
}

export type RowState = Sameness | "onlyA" | "onlyB";

export interface StackRow extends Omit<Comparison, "state"> {
  key: string;
  type: Entity["type"];
  app?: string;
  name: string;
  a?: Entity;
  b?: Entity;
  state: RowState;
}

/** Knowledge objects of stacks ``a`` and ``b``: on both (the same or not) or on one only.
 * Objects of the types that get fingerprints, whether or not they have one ("unknown"
 * on both without comparable ones); others (data, people, lookup files) are not listed. */
export function compareStacks(bundle: CatalogBundle, a: string, b: string): StackRow[] {
  const left = new Map<string, Entity>();
  const right = new Map<string, Entity>();
  for (const e of wholeCatalog(bundle).entities) {
    if (!comparedBySettings(e)) continue;
    if (e.instance === a) left.set(acrossKey(e), e);
    else if (e.instance === b) right.set(acrossKey(e), e);
  }
  const rows: StackRow[] = [];
  for (const key of new Set([...left.keys(), ...right.keys()])) {
    const x = left.get(key);
    const y = right.get(key);
    const one = (x ?? y) as Entity;
    const base = { key, type: one.type, app: one.app, name: one.displayName ?? one.name, a: x, b: y };
    if (x && y) rows.push({ ...base, ...compare(x, y) });
    else rows.push({ ...base, state: x ? "onlyA" : "onlyB", parts: [], enabledDiffers: false, permissionsDiffer: false });
  }
  return rows.sort((p, q) => inOrder(p.type, q.type) || inOrder(p.app ?? "", q.app ?? "") || inOrder(p.name, q.name));
}

/** In a sentence: how the copy elsewhere compares ("Settings differ: alert, display"). */
export function describe(c: Comparison): string {
  const bits: string[] = [];
  if (c.state === "same") bits.push("Same settings");
  else if (c.state === "different") bits.push(c.parts.length ? `Settings differ: ${c.parts.map(partLabel).join(", ")}` : "Settings differ");
  else bits.push("Not compared");
  if (c.enabledDiffers) bits.push("enabled on one only");
  if (c.permissionsDiffer) bits.push("sharing or roles differ");
  return bits.join("; ");
}
