import { describe, expect, it } from "vitest";
import type { Instance } from "../generated/catalog";
import { typeInitials } from "./graphModel";
import { originOf } from "./stacks";

describe("graph marks", () => {
  it("names a type by its initials", () => {
    expect(typeInitials("Deployment Client")).toBe("DC");
    expect(typeInitials("Host")).toBe("H");
    expect(typeInitials("Stream Forwarder")).toBe("SF");
    expect(typeInitials("")).toBe("?");
  });

  it("tells objects built here from those of each imported catalog", () => {
    const i = (id: string, imported?: Instance["imported"]) => ({ id, name: id, kind: "splunkEnterprise", imported }) as Instance;
    expect(originOf(i("sh"))).toEqual({ key: "", name: "Built here" });
    expect(originOf(i("ds")).key).toBe(originOf(i("sh")).key);
    const a = originOf(i("emea", { from: "emea.json" })), b = originOf(i("apac", { from: "index", index: "delvecat", host: "apac-sh" }));
    expect(a.name).toBe("emea.json");
    expect(b.name).toBe("apac-sh");
    expect(a.key).not.toBe(b.key);
  });
});
