import { describe, expect, it } from "vitest";
import { exchangeIndex, FOLLOW_MS, followIndex } from "./transfer";
import { checkDoneWords, checkStoppedWords, importSearch, DEFAULT_IMPORT_OPTIONS, neverSaved } from "./importSchedule";

describe("one exchange index across the Build page", () => {
  it("starts from the scheduled import's, then the builds', then the one most stacks came from", () => {
    expect(exchangeIndex({})).toBe("delvecat_exchange");
    expect(exchangeIndex({ imported: [undefined, "hub_b", "hub_a", "hub_b"] })).toBe("hub_b");
    // A tie goes by name, whatever order the stacks are in.
    expect(exchangeIndex({ imported: ["hub_b", "hub_a"] })).toBe("hub_a");
    expect(exchangeIndex({ build: "hub_x", imported: ["hub_b"] })).toBe("hub_x");
    expect(exchangeIndex({ schedule: "hub_s", build: "hub_x" })).toBe("hub_s");
    // A name Splunk would refuse is passed over, not offered.
    expect(exchangeIndex({ schedule: "bad name", build: " hub_x ", imported: ["no|pe"] })).toBe("hub_x");
  });

  it("knows a scheduled import nobody has saved yet", () => {
    expect(neverSaved({ enabled: false, search: "| delvecatimport index=delvecat_exchange" })).toBe(true);
    expect(neverSaved({ enabled: false, search: importSearch(DEFAULT_IMPORT_OPTIONS) })).toBe(true);
    expect(neverSaved({ enabled: true, search: "| delvecatimport index=delvecat_exchange" })).toBe(false);
    expect(neverSaved({ enabled: false, search: "| delvecatimport index=hub_x" })).toBe(false);
    expect(neverSaved({ enabled: false, search: "| delvecatimport index=delvecat_exchange importnew=true" })).toBe(false);
  });
});

describe("Check now's announcement", () => {
  it("reads out the result in the Last check's words", () => {
    expect(checkDoneWords({ state: "imported", message: "imported 2 stacks", sid: "1.2" }, "1.2")).toBe("Check done: Imported. Imported 2 stacks");
    expect(checkDoneWords({ state: "nothing", message: "", needsDecision: ["ES"] })).toBe("Check done: Nothing taken: 1 new stack waits for you");
    expect(checkDoneWords(null)).toBe("Check done, but its result could not be read.");
  });

  it("does not read an earlier check out as this one", () => {
    expect(checkDoneWords({ state: "imported", message: "imported 2 stacks", sid: "old" }, "new")).toMatch(/^Check done, but the last check recorded is an earlier one/);
  });

  it("follows a shared index only once settled, valid, new and not overridden, looking again only where it had looked", () => {
    expect(FOLLOW_MS).toBeGreaterThanOrEqual(500);
    const shown = { index: "delvecat_exchange", typed: false, looked: true };
    expect(followIndex("hub_exchange", shown)).toEqual({ follow: true, look: true });
    expect(followIndex("hub_exchange", { ...shown, looked: false })).toEqual({ follow: true, look: false });
    expect(followIndex("hub_exchange", { ...shown, typed: true })).toEqual({ follow: false, look: false });
    expect(followIndex("delvecat_exchange", shown)).toEqual({ follow: false, look: false });
    expect(followIndex("bad name", shown)).toEqual({ follow: false, look: false });
    expect(followIndex(undefined, shown)).toEqual({ follow: false, look: false });
  });

  it("tells a screen reader why Check now stopped, not that the check is done", () => {
    expect(checkStoppedWords({ why: "Could not follow the check (search 1.2).", failed: false })).toBe("Check now stopped following the check: Could not follow the check (search 1.2).");
    expect(checkStoppedWords({ why: "index not found", failed: true })).toBe("The check failed: index not found");
  });
});
