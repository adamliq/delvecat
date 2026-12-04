import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { FACETS, scoreBand } from "./search";
import { CHECK_RULES } from "./checkRules";
import { CHECK_TITLES } from "./findings";
import { REMEDIES, SECTIONS } from "./healthView";

const search = (properties: Record<string, unknown>) =>
  ({ id: "i:correlationSearch:es/x", type: "correlationSearch", name: "x", instance: "i", properties }) as unknown as Entity;

describe("risk-based alerting filters", () => {
  it("names the risk and threat object types and score bands", () => {
    const e = search({
      createsRisk: true,
      riskObjects: [{ field: "src", type: "system", score: 40 }, { field: "user", type: "user", score: 0 }],
      threatObjects: [{ field: "dest_ip", type: "ip_address" }],
    });
    expect(FACETS.riskObject(e)).toEqual(["system", "user"]);
    expect(FACETS.threatObject(e)).toEqual(["ip_address"]);
    expect(FACETS.riskScore(e).sort()).toEqual(["0 or no score", "40 to 79"]);
  });
  it("flags a risk action with no risk object, and ignores searches without one", () => {
    expect(FACETS.riskObject(search({ createsRisk: true, riskObjects: [] }))).toEqual(["no risk object"]);
    expect(FACETS.riskObject(search({ createsRisk: false, riskObjects: [{ type: "user" }] }))).toEqual([]);
  });
  it("names the RBA role", () => {
    expect(FACETS.rbaRole(search({ rbaRole: "incidentRule" }))).toEqual(["Finding-based detection (incident rule)"]);
    expect(FACETS.rbaRole(search({ rbaRole: "riskOnly" }))).toEqual(["Risk rule (risk only)"]);
    expect(FACETS.rbaRole(search({}))).toEqual([]);
  });
  it("bands scores", () => {
    expect([null, 0, 1, 39, 40, 79, 80, 100].map(scoreBand)).toEqual([
      "0 or no score", "0 or no score", "1 to 39", "1 to 39", "40 to 79", "40 to 79", "80 and over", "80 and over",
    ]);
  });
  it("the risk checks are described everywhere a check must be", () => {
    for (const c of [
      "riskNoObject", "riskNoScore", "riskFieldNotOutput", "riskNotSurfaced", "riskModelUnaccelerated", "riskRetentionShort",
      "riskRuleSilent", "riskRuleNoisy", "riskFactorNoSource", "riskFactorTypeUnused", "riskFactorOverlap",
    ]) {
      expect(CHECK_TITLES[c as keyof typeof CHECK_TITLES], c).toBeTruthy();
      expect(CHECK_RULES[c], c).toBeTruthy();
      expect(REMEDIES[c], c).toBeTruthy();
      expect(SECTIONS.some((s) => s.checks.includes(c)), c).toBe(true);
    }
  });
});
