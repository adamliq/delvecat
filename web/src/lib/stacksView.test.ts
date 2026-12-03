import { describe, expect, it } from "vitest";
import type { StackRow } from "./fingerprints";
import { countByType } from "./stacksView";

const row = (type: string, state: StackRow["state"], n: number): StackRow =>
  ({ key: `${type}:${n}`, type, name: String(n), state, parts: [] } as unknown as StackRow);

describe("stack comparison counts", () => {
  it("counts rows per type and state in one pass", () => {
    const rows = [row("macro", "same", 1), row("macro", "different", 2), row("macro", "same", 3), row("lookup", "onlyA", 4)];
    const { byType, total } = countByType(rows);
    expect(byType.get("macro")).toEqual({ different: 1, onlyA: 0, onlyB: 0, same: 2, unknown: 0 });
    expect(byType.get("lookup")?.onlyA).toBe(1);
    expect(total).toEqual({ different: 1, onlyA: 1, onlyB: 0, same: 2, unknown: 0 });
    expect(countByType([]).byType.size).toBe(0);
  });
});
