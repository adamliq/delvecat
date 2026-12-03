import type { Entity } from "../generated/catalog";
import { applies, propertyValues, valueStrings, type PropertyDef } from "./structured";

/** Dates more than a year old (a review, an audit, a certification) are due again. */
export const OVERDUE_DAYS = 365;

export interface PropertyStats {
  /** Objects it applies to, those with a value, and those missing a required value. */
  applicable: number;
  filled: number;
  missing: number;
  /** Objects per value. */
  counts: Map<string, number>;
  /** Objects per value (properties that are not search filters: there is no search to link to). */
  holders: Map<string, Entity[]>;
  /** Date properties: objects with a value more than a year older than their stack's measuring time. */
  overdue: number;
  /** Date values that are overdue for at least one object holding them. */
  overdueValues: Set<string>;
}

/**
 * Per structured property: coverage, objects per value, holders and overdue dates, in one
 * pass over the objects. `now` is the measuring time of an object's own stack (ms).
 */
export function propertyStats(entities: readonly Entity[], defs: readonly PropertyDef[], now: (e: Entity) => number): Map<string, PropertyStats> {
  const out = new Map<string, PropertyStats>();
  for (const d of defs) {
    out.set(d.id, { applicable: 0, filled: 0, missing: 0, counts: new Map(), holders: new Map(), overdue: 0, overdueValues: new Set() });
  }
  const parsed = new Map<string, number>();
  const time = (x: string) => {
    let t = parsed.get(x);
    if (t === undefined) parsed.set(x, (t = Date.parse(x)));
    return t;
  };
  for (const e of entities) {
    const props = propertyValues(e);
    const missing = e.annotations?.missingProperties;
    for (const d of defs) {
      const s = out.get(d.id)!;
      const v = props[d.id];
      if (applies(d, e)) {
        s.applicable++;
        if (v !== undefined) s.filled++;
      }
      if (missing?.includes(d.id)) s.missing++;
      if (v === undefined) continue;
      let late = false;
      for (const x of new Set(valueStrings(v))) {
        s.counts.set(x, (s.counts.get(x) ?? 0) + 1);
        if (!d.showInFilters) {
          const list = s.holders.get(x);
          if (list) list.push(e);
          else s.holders.set(x, [e]);
        }
        if (d.type === "date" && (now(e) - time(x)) / 86400000 > OVERDUE_DAYS) {
          late = true;
          s.overdueValues.add(x);
        }
      }
      if (late) s.overdue++;
    }
  }
  return out;
}
