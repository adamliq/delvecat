import { describe, expect, it } from "vitest";
import { indexMatches } from "./indexFacts";
import { licencePool, type ServerRow } from "./servers";

describe("index facts", () => {
  it("matches role index patterns as Splunk does", () => {
    expect(indexMatches("main", "main")).toBe(true);
    expect(indexMatches("*", "main")).toBe(true);
    expect(indexMatches("*", "_audit")).toBe(false);
    expect(indexMatches("_*", "_audit")).toBe(true);
    expect(indexMatches("web*", "web_proxy")).toBe(true);
    expect(indexMatches("web*", "main")).toBe(false);
    expect(indexMatches("a.b", "axb")).toBe(false);
  });
  it("calls license use the pool's except on the license manager", () => {
    expect(licencePool({ roles: ["Search head"] } as unknown as ServerRow)).toBe(true);
    expect(licencePool({ roles: ["Search head", "License manager"] } as unknown as ServerRow)).toBe(false);
  });
});
