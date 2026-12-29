import { afterEach, describe, expect, it } from "vitest";
import { setStaleImportDays, staleBadge, staleImportDays, STALE_IMPORT_DAYS } from "./transfer";

describe("the stale badge of an imported stack", () => {
  const now = Date.parse("2026-12-29T12:00:00Z");
  afterEach(() => { try { globalThis.localStorage?.removeItem("delvecat.staleImportDays"); } catch { /* none here */ } });

  it("counts from when the copy was sent, not from when it was imported", () => {
    // Imported again today, but the copy is ten days old: still old.
    const imported = { at: "2026-12-29T11:00:00Z", sentAt: "2026-12-19T03:00:00Z", index: "hub_x", host: "es-sh" };
    expect(staleBadge(imported, 7, undefined, now)).toMatchObject({ days: 10, text: "Not refreshed for 10 days" });
    expect(staleBadge(imported, 14, undefined, now)).toBeNull();
    expect(staleBadge({ at: "2026-12-10T00:00:00Z" }, 7, undefined, now)?.days).toBe(19); // no sentAt: when imported
    expect(staleBadge(undefined, 7, undefined, now)).toBeNull();
  });

  it("says the sender sent nothing newer when the stack is refreshed from that index", () => {
    const imported = { sentAt: "2026-12-19T03:00:00Z", index: "hub_x", host: "es-sh" };
    const b = staleBadge(imported, 7, "hub_x", now)!;
    expect(b.text).toBe("No newer copy from es-sh in hub_x for 10 days");
    expect(b.title).toContain("check that its scheduled build still runs and sends");
    expect(staleBadge(imported, 7, "other", now)!.text).toBe("Not refreshed for 10 days");
  });

  it("keeps the threshold chosen, within 1 to 365 days", () => {
    expect(staleImportDays()).toBe(STALE_IMPORT_DAYS);
    if (!globalThis.localStorage) return; // no storage here: the default is all there is
    setStaleImportDays(3);
    expect(staleImportDays()).toBe(3);
    setStaleImportDays(9999);
    expect(staleImportDays()).toBe(365);
    globalThis.localStorage.setItem("delvecat.staleImportDays", "x");
    expect(staleImportDays()).toBe(STALE_IMPORT_DAYS);
  });
});
