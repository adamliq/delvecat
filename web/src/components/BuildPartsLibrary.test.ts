import { describe, expect, it } from "vitest";
import { partReports } from "./BuildPartsLibrary";
import { ALL_PARTS } from "../lib/splunkBuild";

describe("partReports", () => {
  const reports = [
    { connector: "splunk.apps" }, { connector: "splunk.appsExtra" }, { connector: "dbConnect.jobMetrics" },
    { connector: "dbConnect.connections" }, { connector: "lineage" },
  ];
  it("matches a Splunk part exactly and a product part by its steps", () => {
    expect(partReports(reports, "apps").map((r) => r.connector)).toEqual(["splunk.apps"]);
    expect(partReports(reports, "dbConnect")).toHaveLength(2);
    expect(partReports(reports, "lineage")).toEqual([]);
  });
  it("every Build page part has a unique id", () => {
    expect(new Set(ALL_PARTS).size).toBe(ALL_PARTS.length);
  });
});
