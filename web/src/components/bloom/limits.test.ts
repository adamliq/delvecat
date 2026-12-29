import { describe, expect, it } from "vitest";
import { clearOf, groupAt, groupRadius, linkLabelRule, MAX_DRAWN, MAX_HELD, roomLeft, shortLabel } from "./limits";

describe("graph limits", () => {
  it("never lets more join than the room left", () => {
    expect(roomLeft(390, 390).room).toBe(10);
    expect(roomLeft(990, 100).room).toBe(10);
    expect(roomLeft(10, MAX_DRAWN)).toMatchObject({ room: 0 });
    expect(roomLeft(10, MAX_DRAWN).why).toMatch(/draws 400 objects at most/);
  });
  it("counts a group once on screen, so more can be held than drawn", () => {
    // 400 held, 164 drawn (the rest in groups): still room, unlike a cap on what is held.
    expect(roomLeft(400, 164).room).toBeGreaterThan(0);
    const full = roomLeft(MAX_HELD, 200);
    expect(full.room).toBe(0);
    expect(full.why).toMatch(/1,000 objects at most, groups included/);
  });
});

describe("shortLabel", () => {
  it("keeps the end of a path, where sources differ", () => {
    const a = shortLabel("/opt/splunk/var/run/splunk/search_telemetry/abc.json", 28);
    const b = shortLabel("/opt/splunk/var/run/splunk/search_telemetry/xyz.json", 28);
    expect(a).not.toBe(b);
    expect(a.length).toBeLessThanOrEqual(28);
    expect(a.startsWith("…/")).toBe(true);
    expect(a.endsWith("abc.json")).toBe(true);
  });
  it("puts one slash after the ellipsis", () => {
    expect(shortLabel("monitor:///var/log/nginx/access.log", 28)).toBe("…/var/log/nginx/access.log");
  });
  it("cuts a very long last part from its end", () => {
    const s = shortLabel("/var/log/" + "x".repeat(60) + ".log", 20);
    expect(s.length).toBeLessThanOrEqual(20);
    expect(s.endsWith(".log")).toBe(true);
  });
  it("keeps the start of ordinary names", () => {
    // Cut between words: the label is the start of the object's accessible name.
    expect(shortLabel("Web - Orders vs Errors by Region and Week", 20)).toBe("Web - Orders vs…");
    expect(shortLabel("short", 20)).toBe("short");
  });
});

describe("groupAt", () => {
  it("puts a group on a member, never at the middle of a ring around a hub", () => {
    const ring = Array.from({ length: 12 }, (_, i) => ({ x: 100 + 50 * Math.cos((i * Math.PI) / 6), y: 100 + 50 * Math.sin((i * Math.PI) / 6) }));
    const at = groupAt(ring);
    expect(Math.hypot(at.x - 100, at.y - 100)).toBeCloseTo(50, 5);
  });
});

describe("linkLabelRule", () => {
  it("labels every link only when few are drawn or few are on screen when zoomed in", () => {
    expect(linkLabelRule(15, Infinity, 1)).toBe(true);
    expect(linkLabelRule(80, Infinity, 1.7)).toBe(false); // after Fit with 80 links on screen
    expect(linkLabelRule(80, 80, 1.7)).toBe(false);
    expect(linkLabelRule(80, 30, 2.5)).toBe(true);
    expect(linkLabelRule(400, 40, 1.2)).toBe(false);
  });
});

describe("clearOf and groupRadius", () => {
  it("moves a group off a hub so their edges are at least the gap apart", () => {
    const at = clearOf({ x: 101, y: 100 }, 20, [{ x: 100, y: 100, r: 26 }], 24);
    expect(Math.hypot(at.x - 100, at.y - 100)).toBeGreaterThanOrEqual(20 + 26 + 24 - 1e-6);
  });
  it("finds a free spot in a crowd, clear of every object", () => {
    const crowd = Array.from({ length: 200 }, (_, i) => ({ x: 100 + 40 * Math.cos(i) * (1 + (i % 5)), y: 100 + 40 * Math.sin(i) * (1 + (i % 5)), r: 9 }));
    const at = clearOf({ x: 100, y: 100 }, 20, crowd, 24);
    for (const o of crowd) expect(Math.hypot(at.x - o.x, at.y - o.y)).toBeGreaterThanOrEqual(20 + 9 + 24 - 1e-6);
  });
  it("leaves a group where it is when there is room", () => {
    expect(clearOf({ x: 300, y: 300 }, 20, [{ x: 100, y: 100, r: 26 }])).toEqual({ x: 300, y: 300 });
  });
  it("draws bigger groups and bundles larger, up to a limit", () => {
    expect(groupRadius(175, "group")).toBeGreaterThan(groupRadius(6, "group"));
    expect(groupRadius(500, "bundle")).toBeGreaterThan(groupRadius(5, "bundle"));
    expect(groupRadius(1e6, "group")).toBe(26);
    expect(groupRadius(1, "bundle")).toBe(11);
  });
});
