import type { RowState, StackRow } from "./fingerprints";

export const STATES: RowState[] = ["different", "onlyA", "onlyB", "same", "unknown"];

const zero = (): Record<RowState, number> => ({ different: 0, onlyA: 0, onlyB: 0, same: 0, unknown: 0 });

/** Rows of a stack comparison counted per type and state, plus the totals, in one pass. */
export function countByType(rows: readonly StackRow[]): { byType: Map<string, Record<RowState, number>>; total: Record<RowState, number> } {
  const byType = new Map<string, Record<RowState, number>>();
  const total = zero();
  for (const r of rows) {
    let c = byType.get(r.type);
    if (!c) byType.set(r.type, (c = zero()));
    c[r.state]++;
    total[r.state]++;
  }
  return { byType, total };
}
