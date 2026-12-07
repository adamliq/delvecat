import { describe, expect, it } from "vitest";
import type { Entity } from "../generated/catalog";
import { FACETS } from "./search";
import { CHECK_RULES } from "./checkRules";
import { CHECK_TITLES } from "./findings";
import { REMEDIES, SECTIONS } from "./healthView";

const search = (properties: Record<string, unknown>, disabled = false) =>
  ({ id: "i:correlationSearch:es/x", type: "correlationSearch", name: "x", instance: "i", disabled, properties }) as unknown as Entity;

describe("ES drilldowns", () => {
  it("filters searches that make findings by whether they have a drilldown", () => {
    expect(FACETS.drilldown(search({ createsNotable: true, drilldowns: [{ search: "index=a" }] }))).toEqual(["has drilldown"]);
    expect(FACETS.drilldown(search({ createsNotable: true }))).toEqual(["no drilldown"]);
    expect(FACETS.drilldown(search({ createsNotable: false }))).toEqual([]);
    expect(FACETS.drilldown(search({ createsNotable: true }, true))).toEqual([]);
    // Only disabled drilldowns: the analyst is offered none.
    expect(FACETS.drilldown(search({ createsNotable: true, drilldowns: [{ search: "index=a", disabled: true }] }))).toEqual(["no drilldown"]);
  });
  it("describes each drilldown check everywhere a check must be", () => {
    for (const c of ["drilldownTokenNotOutput", "drilldownBroken", "drilldownNoTime", "artifactFieldNotOutput"]) {
      expect(CHECK_TITLES[c as keyof typeof CHECK_TITLES], c).toBeTruthy();
      expect(CHECK_RULES[c], c).toBeTruthy();
      expect(REMEDIES[c], c).toBeTruthy();
      expect(SECTIONS.some((s) => s.checks.includes(c)), c).toBe(true);
    }
  });
});

describe("ES 8 and Splunk 10.6 checks", () => {
  it("describes each check everywhere a check must be", () => {
    for (const c of ["linksToMissingPage", "kvStoreNotMigrated", "defaultCertificate"]) {
      expect(CHECK_TITLES[c as keyof typeof CHECK_TITLES], c).toBeTruthy();
      expect(CHECK_RULES[c], c).toBeTruthy();
      expect(REMEDIES[c], c).toBeTruthy();
      expect(SECTIONS.some((s) => s.checks.includes(c)), c).toBe(true);
    }
  });
  it("filters detections by type", () => {
    expect(FACETS.detectionType(search({ detectionType: "findingBased" }))).toEqual(["Finding-based"]);
    expect(FACETS.detectionType(search({}))).toEqual([]);
  });
});
