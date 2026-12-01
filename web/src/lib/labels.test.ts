import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { RESERVED_TYPES, typeGroup } from "./labels";

describe("type groups", () => {
  it("puts every object type in a group, but the reserved ones nothing produces (R-33)", () => {
    const schema = JSON.parse(readFileSync(new URL("../../../schemas/catalog.schema.json", import.meta.url), "utf-8"));
    const types: string[] = schema.$defs.EntityType.enum;
    expect(types.filter((t) => typeGroup(t) === "Other" && !RESERVED_TYPES.has(t))).toEqual([]);
    expect([...RESERVED_TYPES].filter((t) => typeGroup(t) !== "Other")).toEqual([]);
    expect([...RESERVED_TYPES].every((t) => types.includes(t))).toBe(true);
    expect(typeGroup("authToken")).toBe("Platform and access");
    expect(typeGroup("somethingNew")).toBe("Other");
  });
});
