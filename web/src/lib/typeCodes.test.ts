import { describe, expect, it } from "vitest";
import { TYPE_CODES } from "./typeCodes";

describe("type codes", () => {
  it("are unique and short", () => {
    const codes = Object.values(TYPE_CODES);
    expect(new Set(codes).size).toBe(codes.length);
    for (const c of codes) expect(c.length).toBeLessThanOrEqual(2);
    // The pairs that used to collide.
    expect(TYPE_CODES.source).not.toBe(TYPE_CODES.sourcetype);
    expect(TYPE_CODES.index).not.toBe(TYPE_CODES.input);
    expect(TYPE_CODES.dbIdentity).not.toBe(TYPE_CODES.dbInput);
  });
});
