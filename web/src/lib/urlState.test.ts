import { beforeEach, describe, expect, it } from "vitest";
import { COALESCE_MS, historyMode, resetHistoryMode } from "./urlState";

const q = (s: string) => new URLSearchParams(s);

describe("history of the address (R-38)", () => {
  beforeEach(() => resetHistoryMode());
  it("pushes a discrete change and nothing for no change", () => {
    expect(historyMode(q("view=a"), q("view=a"), "/p", 0)).toBe("none");
    expect(historyMode(q("view=a"), q("view=b"), "/p", 0)).toBe("push");
    expect(historyMode(q("view=b"), q("view=b&tab=x"), "/p", 100)).toBe("push");
  });
  it("makes one entry of typing, but not after a pause or on another page", () => {
    expect(historyMode(q(""), q("q=w"), "/p", 0)).toBe("push");
    expect(historyMode(q("q=w"), q("q=we"), "/p", 200)).toBe("replace");
    expect(historyMode(q("q=we"), q("q=web"), "/p", 400)).toBe("replace");
    expect(historyMode(q("q=web"), q("q=web0"), "/p", 400 + COALESCE_MS + 1)).toBe("push");
    expect(historyMode(q("q=web0"), q("q=web01"), "/other", 400 + COALESCE_MS + 2)).toBe("push");
  });
  it("pushes after back, so the entry gone back to is kept", () => {
    expect(historyMode(q(""), q("product=a"), "/search", 0)).toBe("push");
    // Back to "", then another value of the same filter at once: a new entry, not a replace.
    expect(historyMode(q(""), q("product=b"), "/search", 300)).toBe("push");
    // Still on the entry that change made: a run of changes coalesces as before.
    expect(historyMode(q("product=b"), q("product=c"), "/search", 600)).toBe("replace");
  });
  it("counts repeated keys", () => {
    expect(historyMode(q("x=1"), q("x=1&x=2"), "/p", 0)).toBe("push");
  });
});
