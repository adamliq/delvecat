/**
 * What an explorable graph is about: its stages (columns, left to right), how to find an object's neighbours, where to start, and how big an object is.
 * The data flow and the deployment topology each have one.
 */
import type { Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

import type { MarkShape } from "./marks";

export type Shape = MarkShape;

export interface StageDef {
  id: string;
  label: string;
  /** Where the stage sits across the graph, 0 (left) to 1 (right). */
  x: number;
  /** The area's shape and colour, where a stage is an area (the object graph); objects are
   * drawn with their type's mark (lib/marks.ts) whatever their stage. */
  shape?: Shape;
  /** A CSS colour (a variable, so themes apply). */
  color?: string;
}

export interface GraphLink {
  source: string; target: string; kind: string;
  /** Matched by name, not reported by Splunk (the build's "inferred" links). */
  inferred?: boolean;
  /** Every kind of relationship this link stands for, when there are several (a search that
   * reads and writes one lookup); ``kind`` is the first. */
  kinds?: string[];
}
export interface Neighbour { entity: Entity; link: GraphLink }

export interface GraphModel {
  name: string;
  stages: StageDef[];
  /** Objects of this stage are drawn by size (weightOf); "*" for every stage. */
  sizedStage?: string;
  stageOf(e: Entity): string | undefined;
  neighbours(catalog: Catalog, id: string): Neighbour[];
  /** An object by id, for ids the catalog does not hold (a deployment server). */
  resolve?(catalog: Catalog, id: string): Entity | undefined;
  startObject(catalog: Catalog): Entity | undefined;
  startable(catalog: Catalog, q: string): Entity[];
  weightOf(e: Entity): number;
  weightText(e: Entity): string | undefined;
  /** Its page: an object's own, unless said otherwise. */
  pageOf?(e: Entity): string | undefined;
  /** The type's name, for objects of types the catalog does not have. */
  typeName?(e: Entity): string | undefined;
  /** A "smallest shown" filter on the sized stage: its name, choices and their wording. */
  sizeFilter?: { label: string; any: string; values: number[]; option: (v: string) => string };
  /** The search box's prompt. */
  searchHint?: string;
  /** Where one object sits across the graph, when not its stage's place (0 to 1). */
  xOf?(e: Entity): number | undefined;
  /** The arrow goes against the link (a search reads an index: the data goes to the search). */
  reversed?: (kind: string) => boolean;
  /** Arrows in the stored direction by default, as Cypher matches them; drawing them the way
   * data flows (reversed) is a choice. Without it, reversed always applies. */
  flowToggle?: boolean;
  /** A taller drawing (the viewBox height; 640 by default). */
  height?: number;
  /** A short caption for an object, instead of its name (an ad-hoc search: its SPL). */
  captionOf?(e: Entity): string | undefined;
  /** What an object's size means, for the key ("linked objects"). */
  sizeText?: string;
  /** The weight drawn at full size: sizes follow a log scale up to it, the same whatever
   * else is in the graph. */
  sizeRef?: number;
  /** What an arrow means, for the key and the help (default: the relationship's direction). */
  arrowText?: string;
  /** The other objects that are the same machine (to draw a machine's roles as one). */
  sameMachine?(catalog: Catalog, id: string): string[];
  /** A small mark on an object, and what it means. */
  badgeOf?(e: Entity): { text: string; title: string } | undefined;
  /** A note about an object, for the side panel. */
  noteOf?(catalog: Catalog, e: Entity): string | undefined;
}

/**
 * A type's initials, to mark it in the graph: Deployment Client is DC, Host is H.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function typeInitials(label: string): string {
  const words = label.split(/[\s-]+/).filter((w) => /^[A-Za-z]/.test(w));
  return (words.length > 1 ? words.slice(0, 2).map((w) => w[0]) : [words[0]?.[0] ?? "?"]).join("").toUpperCase();
}

/** Neighbours in groups by type: a type with more than `max` of them is one bundle. */
export function bloomWith(model: GraphModel, catalog: Catalog, id: string, max = 12, pick?: (n: Neighbour) => boolean) {
  const all = pick ? model.neighbours(catalog, id).filter(pick) : model.neighbours(catalog, id);
  const byType = new Map<string, Neighbour[]>();
  for (const n of all) byType.set(n.entity.type, [...(byType.get(n.entity.type) ?? []), n]);
  const single: Neighbour[] = [];
  const bundles: { type: string; items: Neighbour[] }[] = [];
  for (const [type, items] of byType) {
    if (items.length > max) bundles.push({ type, items: items.sort((a, b) => model.weightOf(b.entity) - model.weightOf(a.entity)) });
    else single.push(...items);
  }
  return { single, bundles };
}
