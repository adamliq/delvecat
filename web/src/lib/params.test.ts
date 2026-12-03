import { describe, expect, it } from "vitest";
import { MEASURES } from "./dataSize";
import { numParam, oneOf } from "./params";

describe("numParam", () => {
  const p = (q: string) => new URLSearchParams(q);
  it("falls back when missing, empty or not a number", () => {
    expect(numParam(p(""), "cim", 0)).toBe(0);
    expect(numParam(p("cim="), "cim", 0)).toBe(0);
    expect(numParam(p("cim=abc"), "cim", 0, 0, 100)).toBe(0);
    expect(numParam(p("shared=abc"), "shared", 3, 2, 8)).toBe(3);
  });
  it("clamps to the range", () => {
    expect(numParam(p("cim=40"), "cim", 0, 0, 100)).toBe(40);
    expect(numParam(p("cim=400"), "cim", 0, 0, 100)).toBe(100);
    expect(numParam(p("shared=1"), "shared", 3, 2, 8)).toBe(2);
  });
});

describe("oneOf", () => {
  it("keeps a known value and replaces an unknown one", () => {
    expect(oneOf("disk", ["disk", "events"] as const, "disk")).toBe("disk");
    expect(oneOf("events", ["disk", "events"] as const, "disk")).toBe("events");
    expect(oneOf("foo", ["disk", "events"] as const, "disk")).toBe("disk");
    expect(oneOf(null, ["disk", "events"] as const, "disk")).toBe("disk");
  });
});

describe("the data size measure in the address", () => {
  const ids = MEASURES.map((m) => m.id);
  it("is one of the measures, disk when unknown (?by=foo)", () => {
    expect(oneOf("foo", ids, "disk")).toBe("disk");
    expect(oneOf("licence", ids, "disk")).toBe("licence");
    expect(MEASURES.find((m) => m.id === oneOf("foo", ids, "disk"))).toBeDefined();
  });
});
