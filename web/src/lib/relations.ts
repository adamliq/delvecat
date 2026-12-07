import type { Edge, EdgeType, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";

const OUTGOING: Record<EdgeType, string> = {
  contains: "Contains",
  reads: "Reads",
  writes: "Writes to",
  uses: "Uses",
  feeds: "Feeds",
  deploys: "Deploys",
  triggers: "Triggers",
  accelerates: "Accelerates",
  mapsTo: "Applies to",
  grantsAccess: "Can search (incl. inherited)",
  memberOf: "Member of",
  owns: "Owns",
  inherits: "Inherits from",
  readsField: "Reads fields",
  definesField: "Defines fields",
  sameMachine: "Same machine (by name)",
  drillsInto: "Drilldown searches read",
};

const INCOMING: Record<EdgeType, string> = {
  contains: "Contained in",
  reads: "Read by",
  writes: "Written by",
  uses: "Used by",
  feeds: "Fed by",
  deploys: "Deployed by",
  triggers: "Triggered by",
  accelerates: "Accelerated by",
  mapsTo: "Tagged with",
  grantsAccess: "Searchable by roles",
  memberOf: "Members",
  owns: "Owned by",
  inherits: "Inherited by",
  readsField: "Fields read by",
  definesField: "Defined by",
  sameMachine: "Same machine (by name)",
  drillsInto: "Read by drilldown searches of",
};

export interface RelationGroup {
  label: string;
  direction: "out" | "in";
  edgeType: EdgeType;
  entities: Entity[];
}

// Upstream context first (where it lives, what feeds it), then what it points at.
const ORDER: string[] = [
  "in:contains", "in:feeds", "in:writes", "out:uses", "out:reads", "out:feeds", "out:writes",
  "out:memberOf", "out:inherits", "out:grantsAccess", "in:grantsAccess", "in:memberOf",
  "in:inherits", "in:uses", "in:reads", "out:mapsTo", "in:mapsTo", "in:owns", "out:contains", "out:owns",
];

/** One collator for every comparison (hub objects have tens of thousands of neighbours). */
const byName = new Intl.Collator();

export function relationGroups(catalog: Catalog, id: string): RelationGroup[] {
  const groups = new Map<string, RelationGroup>();
  const add = (edge: Edge, direction: "out" | "in") => {
    const other = catalog.byId.get(direction === "out" ? edge.to : edge.from);
    if (!other) return;
    // A Splunk Web expose rule's access is proxy access to a REST route, not search access.
    const exposes = edge.type === "grantsAccess" && catalog.byId.get(edge.from)?.type === "webExposeRule";
    const key = `${direction}:${edge.type}${exposes ? ":web" : ""}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        label: exposes
          ? (direction === "out" ? "Exposes through Splunk Web (configured)" : "Exposed through Splunk Web by")
          : (direction === "out" ? OUTGOING : INCOMING)[edge.type],
        direction,
        edgeType: edge.type,
        entities: [],
      };
      groups.set(key, g);
    }
    g.entities.push(other);
  };
  catalog.edgesFrom(id).forEach((e) => add(e, "out"));
  catalog.edgesTo(id).forEach((e) => add(e, "in"));
  const rank = (k: string) => {
    const i = ORDER.indexOf(k.replace(/:web$/, ""));
    return i === -1 ? ORDER.length : i;
  };
  return [...groups.entries()]
    .sort(([a], [b]) => rank(a) - rank(b))
    .map(([, g]) => ({ ...g, entities: g.entities.sort((x, y) => byName.compare(x.name, y.name)) }));
}
