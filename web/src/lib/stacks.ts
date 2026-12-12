/**
 * Catalogs of several stacks: the stack an object is on (also one removed since), and a
 * catalog's history limited to one stack. Ids have the form instance:type:name, so the
 * stack of an object that is gone shows in its id.
 */
import type { CatalogBundle, ChangeSummary, Instance } from "../generated/catalog";
import type { Catalog } from "./catalog";

/** The stack an id is of, by its form: the longest of these stack ids it starts with. */
export function stackOfId(id: string, instances: string[]): string | undefined {
  let best: string | undefined;
  for (const i of instances) if (id.startsWith(`${i}:`) && (!best || i.length > best.length)) best = i;
  return best;
}

/** The stack an object is on: its own, or, for one no longer in the catalog, its id's. */
export function stackOf(catalog: Catalog, id: string): string | undefined {
  return catalog.byId.get(id)?.instance ?? stackOfId(id, catalog.bundle.instances.map((i) => i.id));
}

/** Whether an id is of this stack: one of its objects (``here``), or an object not in the
 * catalog (removed) with an id of this stack's. */
function onStack(b: CatalogBundle, instance: string, here: Set<string>): (id: string) => boolean {
  const instances = b.instances.map((i) => i.id);
  let elsewhere: Set<string> | undefined; // objects of the other stacks, when needed
  return (id) => {
    if (here.has(id)) return true;
    if (stackOfId(id, instances) !== instance) return false;
    elsewhere ??= new Set(b.entities.filter((e) => e.instance !== instance).map((e) => e.id));
    return !elsewhere.has(id);
  };
}

/** A build's changes limited to the objects ``keep`` accepts. */
export function changesOn(c: ChangeSummary, keep: (id: string) => boolean): ChangeSummary {
  const out: ChangeSummary = { ...c, added: c.added.filter(keep), modified: c.modified.filter(keep), removed: c.removed.filter((r) => keep(r.id)) };
  if (c.details) out.details = Object.fromEntries(Object.entries(c.details).filter(([id]) => keep(id)));
  // Relationships with an end on the stack; counted again from what is listed (the build
  // lists up to 500 of each, so for one stack the counts can be lower than the stack's own).
  const r = c.relationships as { counts: Record<string, { added?: number; removed?: number }>; added: { from: string; to: string; type: string }[]; removed: { from: string; to: string; type: string }[] } | undefined;
  if (r) {
    const added = r.added.filter((l) => keep(l.from) || keep(l.to));
    const removed = r.removed.filter((l) => keep(l.from) || keep(l.to));
    const counts: Record<string, { added?: number; removed?: number }> = {};
    for (const l of added) (counts[l.type] ??= {}).added = (counts[l.type].added ?? 0) + 1;
    for (const l of removed) (counts[l.type] ??= {}).removed = (counts[l.type].removed ?? 0) + 1;
    out.relationships = { ...r, counts, added, removed } as ChangeSummary["relationships"];
  }
  return out;
}

/**
 * A catalog's history limited to one stack (``here``: the ids of its objects): the changes
 * of this build and of the earlier ones kept, the findings fixed since the last build, and
 * the build's reports (the stack's own, and those about the whole catalog).
 */
export function historyOn(b: CatalogBundle, instance: string, here: Set<string>): Partial<CatalogBundle> {
  const keep = onStack(b, instance, here);
  const out: Partial<CatalogBundle> = {};
  if (b.changes) out.changes = changesOn(b.changes, keep);
  if (b.changeHistory) out.changeHistory = b.changeHistory.map((c) => changesOn(c, keep));
  if (b.resolvedFindings) out.resolvedFindings = b.resolvedFindings.filter((r) => keep(r.id));
  if (b.ingestionReport) out.ingestionReport = b.ingestionReport.filter((r) => !r.instance || r.instance === instance);
  return out;
}

const wholes = new WeakMap<CatalogBundle, CatalogBundle>();

/** Record that ``part`` is ``whole`` limited to one stack (see wholeCatalog). */
export function cutFrom(part: CatalogBundle, whole: CatalogBundle): CatalogBundle {
  wholes.set(part, wholeCatalog(whole));
  return part;
}

/** The catalog of every stack that a one-stack catalog was cut from, or the catalog itself.
 * What builds keep for the whole catalog only (the health trend) is read from it. */
export const wholeCatalog = (b: CatalogBundle): CatalogBundle => wholes.get(b) ?? b;

/** Where an instance's objects came from, for the graph's rings: built here (""), or one
 * imported catalog (all its instances share a source). Every part of a catalog is one
 * deployment: this marks origin, not a boundary. */
export function originOf(instance: Instance | undefined): { key: string; name: string } {
  const i = instance?.imported;
  if (!i) return { key: "", name: "Built here" };
  return { key: [i.from, i.index, i.host].map((x) => x ?? "").join("\u0000"), name: i.host || i.index || i.from || "Imported" };
}
