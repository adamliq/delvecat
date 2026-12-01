import { describe, expect, it } from "vitest";
import type { Instance } from "../generated/catalog";
import { typeInitials } from "./graphModel";
import { matchStack } from "./stacks";

describe("graph marks", () => {
  it("names a type by its initials", () => {
    expect(typeInitials("Deployment Client")).toBe("DC");
    expect(typeInitials("Host")).toBe("H");
    expect(typeInitials("Stream Forwarder")).toBe("SF");
    expect(typeInitials("")).toBe("?");
  });

  it("tells objects built here from those of each imported catalog", () => {
    const i = (id: string, imported?: Instance["imported"]) => ({ id, name: id, kind: "splunkEnterprise", imported }) as Instance;
    expect(matchStack(i("sh"))).toEqual({ key: "", name: "Built here" });
    expect(matchStack(i("ds")).key).toBe(matchStack(i("sh")).key);
    const a = matchStack(i("emea", { from: "emea.json" })), b = matchStack(i("apac", { from: "index", index: "delvecat", host: "apac-sh" }));
    expect(a.name).toBe("emea.json");
    expect(b.name).toBe("apac-sh");
    expect(a.key).not.toBe(b.key);
  });
});
